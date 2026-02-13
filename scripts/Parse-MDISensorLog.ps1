<#
.SYNOPSIS
    Parses Microsoft Defender for Identity sensor logs and generates a health report.

.DESCRIPTION
    Reads MDI sensor log files (Microsoft.Tri.Sensor*.log) from a specified path and
    analyzes them for known error patterns including:
    - gMSA password retrieval failures
    - LDAP connection/authentication failures
    - Name resolution (NNR) issues
    - Advanced auditing detection problems
    - Domain mapping discrepancies
    - DNS resolution status
    - Certificate/TLS errors
    - Network capture (ETW) issues
    - Resource/memory warnings
    - Sensor update failures
    - RADIUS/VPN integration issues

    Outputs a structured health report to the console and optionally to a file.

.PARAMETER LogPath
    Path to a folder containing MDI sensor log files, or a single log file.
    Accepts exported logs copied from the sensor machine.

.PARAMETER OutputPath
    Optional. Path to write the HTML or text report. If omitted, outputs to console only.

.PARAMETER OutputFormat
    Report format: 'Text' (default) or 'Html'.

.PARAMETER SensorName
    Optional. Friendly name for this sensor (e.g., DC hostname) to label the report.

.PARAMETER HoursBack
    Only analyze log entries from the last N hours. Default: 0 (all entries).

.EXAMPLE
    .\Parse-MDISensorLog.ps1 -LogPath "C:\ExportedLogs\MySensor"

.EXAMPLE
    .\Parse-MDISensorLog.ps1 -LogPath "C:\ExportedLogs\MySensor" -SensorName "MySensor" -OutputPath ".\MySensor-report.txt" -HoursBack 48

.EXAMPLE
    .\Parse-MDISensorLog.ps1 -LogPath "C:\ExportedLogs\MySensor\Microsoft.Tri.Sensor.log" -OutputFormat Html -OutputPath ".\report.html"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0, HelpMessage = "Path to MDI sensor log folder or file")]
    [string]$LogPath,

    [Parameter(Mandatory = $false)]
    [string]$OutputPath,

    [Parameter(Mandatory = $false)]
    [ValidateSet('Text', 'Html')]
    [string]$OutputFormat = 'Text',

    [Parameter(Mandatory = $false)]
    [string]$SensorName = "Unknown Sensor",

    [Parameter(Mandatory = $false)]
    [int]$HoursBack = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region --- Known Error Pattern Definitions ---

# Each pattern has: Name, Category, Severity, Regex, Description, Remediation
$KnownPatterns = @(
    # ── gMSA / Authentication ──
    @{
        Name        = 'gMSA_RetrievalFailure'
        Category    = 'Authentication'
        Severity    = 'Critical'
        Pattern     = 'GetGroupManagedServiceAccountTokenAsync.*IsSuccess\s*=\s*False'
        Description = 'gMSA password retrieval failed. Sensor cannot authenticate to AD.'
        Remediation = 'Verify the DC computer account is in the gMSA PrincipalsAllowedToRetrieveManagedPassword group. Run Test-ADServiceAccount on the DC. Ensure KDS root key is available.'
    },
    @{
        Name        = 'gMSA_AccountNotFound'
        Category    = 'Authentication'
        Severity    = 'Critical'
        Pattern     = 'GroupManagedServiceAccount.*not found|gMSA.*not found|Cannot find.*gMSA'
        Description = 'gMSA account could not be located in Active Directory.'
        Remediation = 'Verify the gMSA account exists and is reachable from this domain. Check cross-domain trust if sensor is in a child domain.'
    },
    @{
        Name        = 'LDAP_AuthFailure'
        Category    = 'Authentication'
        Severity    = 'Critical'
        Pattern     = 'LdapConnection.*authentication fail|LDAP.*authentication fail|LdapException.*InvalidCredentials|AcceptSecurityContext.*error'
        Description = 'LDAP connection failed due to authentication error.'
        Remediation = 'This typically follows gMSA retrieval failure. Fix gMSA first. Also check network connectivity to the DC LDAP port (389/636).'
    },
    @{
        Name        = 'LDAP_ConnectionFailure'
        Category    = 'Connectivity'
        Severity    = 'Critical'
        Pattern     = 'LdapConnection.*failed|Failed to connect.*LDAP|LdapException.*Unavailable|LDAP.*connection.*refused'
        Description = 'LDAP connection could not be established.'
        Remediation = 'Check network connectivity to DC on ports 389/636. Verify LDAP service is running. Check firewall rules.'
    },
    @{
        Name        = 'LDAP_SessionFailure'
        Category    = 'Connectivity'
        Severity    = 'High'
        Pattern     = 'LdapSession.*fail|Ldap.*session.*error|Failed.*LDAP.*session'
        Description = 'LDAP session could not be maintained.'
        Remediation = 'Check for intermittent network issues. Review DC LDAP service health.'
    },

    # ── Name Resolution (NNR) ──
    @{
        Name        = 'NNR_LowSuccessRate'
        Category    = 'NameResolution'
        Severity    = 'High'
        Pattern     = 'NameResolution.*success.*rate.*low|NNR.*success.*rate|ActiveNameResolution.*low'
        Description = 'Active name resolution success rate is below threshold.'
        Remediation = 'Check if NTLM, NetBIOS, or RDP are available on the network. If legacy protocols are intentionally disabled (DC hardening), consider if this alert is expected. Verify DNS reverse lookup zones are configured.'
    },
    @{
        Name        = 'NNR_Failure'
        Category    = 'NameResolution'
        Severity    = 'Warning'
        Pattern     = 'NameResolution.*fail|NNR.*fail|Failed.*resolve.*name|name resolution.*error'
        Description = 'Individual name resolution attempts are failing.'
        Remediation = 'Check DNS configuration, reverse lookup zones, and whether NTLM/NetBIOS/RDP resolution methods are available.'
    },
    @{
        Name        = 'NNR_MethodUnavailable'
        Category    = 'NameResolution'
        Severity    = 'Warning'
        Pattern     = 'NTLM.*not available|NetBIOS.*disabled|RDP.*not available|SMBv1.*disabled|LLMNR.*disabled'
        Description = 'One or more name resolution methods are unavailable (possibly by design from DC hardening).'
        Remediation = 'If legacy protocols were intentionally disabled, this may be expected. Otherwise check protocol configuration.'
    },

    # ── Advanced Auditing ──
    @{
        Name        = 'Audit_NotEnabled'
        Category    = 'Auditing'
        Severity    = 'High'
        Pattern     = 'Advanced.*Audit.*not enabled|audit.*policy.*not configured|auditing.*disabled|Directory.*Service.*auditing.*not'
        Description = 'Advanced auditing does not appear to be enabled.'
        Remediation = 'Run auditpol /get /category:* on the DC. Verify DS Access subcategories are set to Success+Failure. Check for GPO vs local policy conflicts.'
    },
    @{
        Name        = 'Audit_PolicyMismatch'
        Category    = 'Auditing'
        Severity    = 'High'
        Pattern     = 'audit.*policy.*mismatch|audit.*configuration.*inconsist'
        Description = 'Audit policy shows inconsistency between GPO and effective policy.'
        Remediation = 'Run auditpol /get /category:* and compare with GPO settings. The GUI may show enabled while backend has different values. Use Test-MDIAdvancedAudit.ps1 to validate.'
    },
    @{
        Name        = 'Audit_EventCollectionIssue'
        Category    = 'Auditing'
        Severity    = 'Warning'
        Pattern     = 'Event.*collection.*fail|Windows.*Event.*Log.*error|EventLog.*access.*denied'
        Description = 'Sensor cannot collect Windows security events.'
        Remediation = 'Ensure the sensor service account has permissions to read the Security event log. Check Event Log service health.'
    },

    # ── Domain / Forest Detection ──
    @{
        Name        = 'Domain_DetectionMismatch'
        Category    = 'DomainMapping'
        Severity    = 'High'
        Pattern     = 'domain.*mismatch|forest.*detection|domain.*mapping.*error|SensorDomain.*differ'
        Description = 'Sensor detected domain differs from expected domain.'
        Remediation = 'Sensor may report as parent domain instead of child domain. Check forest trust configuration and sensor installation parameters.'
    },
    @{
        Name        = 'Domain_ForestRootDetection'
        Category    = 'DomainMapping'
        Severity    = 'Warning'
        Pattern     = 'ForestRoot|forest.*root.*domain|ParentDomain'
        Description = 'Sensor is referencing the forest root domain (may indicate domain mapping to parent instead of child).'
        Remediation = 'If sensor shows wrong domain in portal, this may be the cause. Review sensor configuration and forest trust relationships.'
    },
    @{
        Name        = 'Domain_TrustIssue'
        Category    = 'DomainMapping'
        Severity    = 'High'
        Pattern     = 'trust.*fail|trust.*error|trusted.*domain.*not.*reachable|cross.domain.*fail'
        Description = 'Domain trust relationship issue detected.'
        Remediation = 'Verify domain trust relationships with nltest /domain_trusts. Ensure the sensor can reach all trusted domain DCs.'
    },

    # ── DNS ──
    @{
        Name        = 'DNS_ResolutionSuccess'
        Category    = 'DNS'
        Severity    = 'Info'
        Pattern     = 'DNS.*resolv.*success|Successfully.*resolved.*DNS|DnsResolution.*success'
        Description = 'DNS resolution is working correctly.'
        Remediation = 'No action needed. DNS is healthy.'
    },
    @{
        Name        = 'DNS_ResolutionFailure'
        Category    = 'DNS'
        Severity    = 'High'
        Pattern     = 'DNS.*resolv.*fail|DNS.*lookup.*fail|DnsResolution.*error|Cannot.*resolve.*DNS'
        Description = 'DNS resolution is failing.'
        Remediation = 'Check DNS server configuration on the DC. Verify forward and reverse lookup zones. Test with nslookup/Resolve-DnsName.'
    },

    # ── Network Capture / ETW ──
    @{
        Name        = 'ETW_CaptureFailure'
        Category    = 'NetworkCapture'
        Severity    = 'Critical'
        Pattern     = 'ETW.*fail|NetworkCapture.*fail|packet.*capture.*error|Npcap.*error|WinPcap.*error'
        Description = 'Network traffic capture (ETW) is failing.'
        Remediation = 'Ensure Npcap/WinPcap is installed and functioning. Restart the sensor service. Check for driver conflicts.'
    },
    @{
        Name        = 'ETW_DroppedPackets'
        Category    = 'NetworkCapture'
        Severity    = 'Warning'
        Pattern     = 'dropped.*packet|packet.*loss|ETW.*dropped|NetworkCapture.*drop'
        Description = 'Network capture is dropping packets.'
        Remediation = 'Sensor may be under high network load. Check CPU/memory on the DC. Consider sensor sizing guidance from Microsoft.'
    },

    # ── Certificate / TLS ──
    @{
        Name        = 'Cert_TLSFailure'
        Category    = 'Certificate'
        Severity    = 'High'
        Pattern     = 'certificate.*error|TLS.*fail|SSL.*error|certificate.*expired|certificate.*not trusted|certificate.*validation.*fail'
        Description = 'TLS/certificate error detected.'
        Remediation = 'Check if the sensor can reach the MDI cloud service. Verify proxy/firewall is not intercepting TLS. Check certificate trust chain.'
    },
    @{
        Name        = 'Cert_CloudConnectivity'
        Category    = 'Certificate'
        Severity    = 'Critical'
        Pattern     = 'cloud.*connect.*fail|Cannot.*reach.*service|sensor.*cloud.*error|atp.*endpoint.*fail|workspace.*unreachable'
        Description = 'Sensor cannot connect to the MDI cloud service.'
        Remediation = 'Check internet connectivity from DC. Verify proxy settings in sensor config. Ensure *.atp.azure.com is accessible.'
    },

    # ── Resource / Performance ──
    @{
        Name        = 'Resource_HighMemory'
        Category    = 'Performance'
        Severity    = 'Warning'
        Pattern     = 'memory.*threshold|high.*memory|OutOfMemory|memory.*pressure|low.*memory'
        Description = 'Sensor is experiencing memory pressure.'
        Remediation = 'Check available RAM on DC. MDI sensor requires minimum 6GB RAM. Review other services competing for memory.'
    },
    @{
        Name        = 'Resource_HighCPU'
        Category    = 'Performance'
        Severity    = 'Warning'
        Pattern     = 'CPU.*threshold|high.*CPU.*usage|processor.*overload'
        Description = 'Sensor is experiencing high CPU usage.'
        Remediation = 'Review DC CPU utilization. Ensure DC meets minimum hardware requirements for MDI sensor.'
    },
    @{
        Name        = 'Resource_DiskSpace'
        Category    = 'Performance'
        Severity    = 'Warning'
        Pattern     = 'disk.*space|storage.*full|log.*rotation.*fail|insufficient.*disk'
        Description = 'Disk space issues detected.'
        Remediation = 'Free up disk space on the DC. MDI sensor logs can grow large. Check log rotation settings.'
    },

    # ── Sensor Lifecycle ──
    @{
        Name        = 'Sensor_StartFailure'
        Category    = 'SensorLifecycle'
        Severity    = 'Critical'
        Pattern     = 'SensorService.*fail.*start|sensor.*failed.*to.*start|service.*start.*error'
        Description = 'Sensor service failed to start.'
        Remediation = 'Check Windows Event Log for service errors. Verify sensor installation integrity. Reinstall if necessary.'
    },
    @{
        Name        = 'Sensor_CrashOrRestart'
        Category    = 'SensorLifecycle'
        Severity    = 'High'
        Pattern     = 'UnhandledException|sensor.*crash|fatal.*error|sensor.*restart.*unexpected'
        Description = 'Sensor crashed or restarted unexpectedly.'
        Remediation = 'Check for application crash dumps. Review Windows Event Log. Consider opening a Microsoft support case if recurring.'
    },
    @{
        Name        = 'Sensor_UpdateFailure'
        Category    = 'SensorLifecycle'
        Severity    = 'High'
        Pattern     = 'update.*fail|Updater.*error|upgrade.*fail|download.*fail.*sensor'
        Description = 'Sensor update/upgrade failed.'
        Remediation = 'Check internet connectivity and proxy settings. Verify the sensor can reach the MDI update endpoints. Try manual update.'
    },
    @{
        Name        = 'Sensor_VersionMismatch'
        Category    = 'SensorLifecycle'
        Severity    = 'Warning'
        Pattern     = 'version.*mismatch|incompatible.*version|outdated.*sensor'
        Description = 'Sensor version may be outdated or incompatible.'
        Remediation = 'Update the sensor to the latest version through the MDI portal or manual download.'
    },
    @{
        Name        = 'Sensor_Started'
        Category    = 'SensorLifecycle'
        Severity    = 'Info'
        Pattern     = 'SensorService.*started|Sensor.*started successfully|service.*is.*running'
        Description = 'Sensor service started successfully.'
        Remediation = 'No action needed.'
    },

    # ── RADIUS / VPN ──
    @{
        Name        = 'RADIUS_Failure'
        Category    = 'RADIUS'
        Severity    = 'Warning'
        Pattern     = 'RADIUS.*fail|RADIUS.*error|RADIUS.*timeout|accounting.*fail'
        Description = 'RADIUS accounting integration issue.'
        Remediation = 'Verify RADIUS shared secret and endpoint configuration. Check network connectivity to NPS/RADIUS server.'
    },

    # ── SAM-R / Lateral Movement Path ──
    @{
        Name        = 'SAMR_Failure'
        Category    = 'SAM-R'
        Severity    = 'Warning'
        Pattern     = 'SAM-R.*fail|SAM.*Remote.*error|SamrConnection.*fail|lateral.*movement.*path.*error'
        Description = 'SAM-R connection failed (used for lateral movement path detection).'
        Remediation = 'Verify SAM-R permissions are configured per MDI documentation. Check Remote Registry service status on target machines.'
    },

    # ── Event Forwarding ──
    @{
        Name        = 'SIEM_ForwardingIssue'
        Category    = 'EventForwarding'
        Severity    = 'Warning'
        Pattern     = 'Syslog.*fail|SIEM.*forward.*error|event.*forward.*fail'
        Description = 'SIEM/Syslog event forwarding issue.'
        Remediation = 'Check SIEM integration configuration in the MDI portal. Verify network connectivity to the SIEM endpoint.'
    },

    # ── Delayed / Queued Events ──
    @{
        Name        = 'Event_QueueBacklog'
        Category    = 'Performance'
        Severity    = 'Warning'
        Pattern     = 'queue.*backlog|event.*queue.*full|delayed.*processing|event.*drop.*queue'
        Description = 'Event processing queue has a backlog.'
        Remediation = 'Sensor may be under heavy load. Check DC performance counters. Consider if the DC handles too many authentication events for the sensor capacity.'
    }
)

#endregion

#region --- Helper Functions ---

function Get-LogFiles {
    param([string]$Path)

    if (Test-Path $Path -PathType Leaf) {
        return @(Get-Item $Path)
    }
    elseif (Test-Path $Path -PathType Container) {
        $files = Get-ChildItem -Path $Path -Filter "Microsoft.Tri.Sensor*.log" -Recurse -File
        if (-not $files) {
            # Also try common alternate patterns
            $files = Get-ChildItem -Path $Path -Filter "*.log" -Recurse -File |
                Where-Object { $_.Name -match 'Sensor|sensor|MDI|mdi|Tri' }
        }
        if (-not $files) {
            # Fall back to all .log files if nothing matches
            $files = Get-ChildItem -Path $Path -Filter "*.log" -Recurse -File
            if ($files) {
                Write-Warning "No MDI-specific log files found. Falling back to all .log files in path."
            }
        }
        return $files
    }
    else {
        throw "Path not found: $Path"
    }
}

function Parse-LogLine {
    param([string]$Line)

    # MDI sensor log format variations:
    # 2026-02-10 08:30:15.1234567Z 1234 Info  ComponentName Message
    # 2026-02-10 08:30:15.1234567+00:00 1234 Info ComponentName Message
    # [2026-02-10 08:30:15.123] [Info] [Component] Message
    $parsed = $null

    # Pattern 1: Standard MDI format
    if ($Line -match '^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[\.\d]*[Z]?)\s+(\d+)\s+(Info|Error|Warn|Warning|Fatal|Debug|Verbose)\s+(\S+)\s+(.*)$') {
        $parsed = @{
            Timestamp = $Matches[1]
            ThreadId  = $Matches[2]
            Level     = $Matches[3]
            Component = $Matches[4]
            Message   = $Matches[5]
            Raw       = $Line
        }
    }
    # Pattern 2: Bracketed format
    elseif ($Line -match '^\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[\.\d]*)\]\s*\[(\w+)\]\s*\[([^\]]*)\]\s*(.*)$') {
        $parsed = @{
            Timestamp = $Matches[1]
            ThreadId  = '0'
            Level     = $Matches[2]
            Component = $Matches[3]
            Message   = $Matches[4]
            Raw       = $Line
        }
    }
    # Pattern 3: Simple timestamp + level
    elseif ($Line -match '^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[\.\d]*[Z]?[\+\-\d:]*)\s+(Info|Error|Warn|Warning|Fatal|Debug|Verbose)\s+(.*)$') {
        $parsed = @{
            Timestamp = $Matches[1]
            ThreadId  = '0'
            Level     = $Matches[2]
            Component = 'Unknown'
            Message   = $Matches[3]
            Raw       = $Line
        }
    }

    if ($parsed -and $parsed.Level -eq 'Warning') {
        $parsed.Level = 'Warn'
    }

    return $parsed
}

function Get-TimestampFromString {
    param([string]$TimestampStr)

    $ts = $TimestampStr -replace 'Z$', '' -replace '\+\d{2}:\d{2}$', ''
    try {
        return [datetime]::Parse($ts)
    }
    catch {
        return $null
    }
}

function Format-SeverityTag {
    param([string]$Severity)
    switch ($Severity) {
        'Critical' { return '[CRITICAL]' }
        'High'     { return '[HIGH]    ' }
        'Warning'  { return '[WARNING] ' }
        'Info'     { return '[INFO]    ' }
        default    { return '[UNKNOWN] ' }
    }
}

#endregion

#region --- Main Analysis ---

Write-Host ""
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  MDI Sensor Log Health Report" -ForegroundColor Cyan
Write-Host "  Sensor: $SensorName" -ForegroundColor Cyan
Write-Host "  Date:   $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""

# Collect log files
try {
    $logFiles = Get-LogFiles -Path $LogPath
}
catch {
    Write-Error "Failed to find log files: $_"
    exit 1
}

if (-not $logFiles -or $logFiles.Count -eq 0) {
    Write-Error "No log files found at: $LogPath"
    exit 1
}

Write-Host "Found $($logFiles.Count) log file(s):" -ForegroundColor White
foreach ($f in $logFiles) {
    Write-Host "  - $($f.Name) ($([math]::Round($f.Length / 1KB, 1)) KB)" -ForegroundColor Gray
}
Write-Host ""

# Initialize result containers
$findings = [System.Collections.ArrayList]::new()
$severityCounts = @{ Critical = 0; High = 0; Warning = 0; Info = 0 }
$categoryCounts = @{}
$levelCounts = @{ Info = 0; Warn = 0; Error = 0; Fatal = 0; Debug = 0; Verbose = 0 }
$totalLines = 0
$parsedLines = 0
$skippedByTime = 0
$firstTimestamp = $null
$lastTimestamp = $null
$cutoffTime = if ($HoursBack -gt 0) { (Get-Date).AddHours(-$HoursBack) } else { $null }

# Per-pattern match tracking
$patternMatches = @{}
foreach ($p in $KnownPatterns) {
    $patternMatches[$p.Name] = [System.Collections.ArrayList]::new()
}

# Unique error messages (for the general error/warning summary)
$uniqueErrors = @{}
$uniqueWarnings = @{}

# Domain-related lines
$domainLines = [System.Collections.ArrayList]::new()

# gMSA-related lines
$gmsaLines = [System.Collections.ArrayList]::new()

# Process each log file
foreach ($logFile in $logFiles) {
    Write-Host "Parsing: $($logFile.Name)..." -ForegroundColor Yellow -NoNewline

    $reader = $null
    try {
        $reader = [System.IO.StreamReader]::new($logFile.FullName)
        $lineNum = 0

        while ($null -ne ($line = $reader.ReadLine())) {
            $lineNum++
            $totalLines++

            if ([string]::IsNullOrWhiteSpace($line)) { continue }

            $entry = Parse-LogLine -Line $line
            if (-not $entry) { continue }

            $parsedLines++

            # Time filtering
            $ts = Get-TimestampFromString -TimestampStr $entry.Timestamp
            if ($ts) {
                if ($cutoffTime -and $ts -lt $cutoffTime) {
                    $skippedByTime++
                    continue
                }
                if (-not $firstTimestamp -or $ts -lt $firstTimestamp) { $firstTimestamp = $ts }
                if (-not $lastTimestamp -or $ts -gt $lastTimestamp) { $lastTimestamp = $ts }
            }

            # Count log levels
            if ($levelCounts.ContainsKey($entry.Level)) {
                $levelCounts[$entry.Level]++
            }

            # Track unique errors and warnings
            if ($entry.Level -eq 'Error') {
                $msgKey = $entry.Message
                if ($msgKey.Length -gt 120) { $msgKey = $msgKey.Substring(0, 120) }
                if ($uniqueErrors.ContainsKey($msgKey)) {
                    $uniqueErrors[$msgKey]++
                } else {
                    $uniqueErrors[$msgKey] = 1
                }
            }
            elseif ($entry.Level -eq 'Warn') {
                $msgKey = $entry.Message
                if ($msgKey.Length -gt 120) { $msgKey = $msgKey.Substring(0, 120) }
                if ($uniqueWarnings.ContainsKey($msgKey)) {
                    $uniqueWarnings[$msgKey]++
                } else {
                    $uniqueWarnings[$msgKey] = 1
                }
            }

            # Track domain-related lines
            if ($line -match 'domain|forest|DomainName|ForestName|SensorDomain') {
                [void]$domainLines.Add($entry)
            }

            # Track gMSA-related lines
            if ($line -match 'gMSA|GroupManagedServiceAccount|ManagedServiceAccount|ManagedPassword') {
                [void]$gmsaLines.Add($entry)
            }

            # Check against known patterns
            foreach ($pattern in $KnownPatterns) {
                if ($entry.Message -match $pattern.Pattern -or $line -match $pattern.Pattern) {
                    [void]$patternMatches[$pattern.Name].Add(@{
                        Entry    = $entry
                        File     = $logFile.Name
                        LineNum  = $lineNum
                    })
                }
            }
        }
    }
    finally {
        if ($reader) { $reader.Close() }
    }

    Write-Host " Done ($lineNum lines)" -ForegroundColor Green
}

Write-Host ""

# Build findings from pattern matches
foreach ($pattern in $KnownPatterns) {
    $patternHits = $patternMatches[$pattern.Name]
    if ($patternHits.Count -gt 0) {
        [void]$findings.Add(@{
            Name          = $pattern.Name
            Category      = $pattern.Category
            Severity      = $pattern.Severity
            Description   = $pattern.Description
            Remediation   = $pattern.Remediation
            Count         = $patternHits.Count
            FirstSeen     = if ($patternHits[0].Entry.Timestamp) { $patternHits[0].Entry.Timestamp } else { 'N/A' }
            LastSeen      = if ($patternHits[-1].Entry.Timestamp) { $patternHits[-1].Entry.Timestamp } else { 'N/A' }
            SampleMessage = $patternHits[0].Entry.Message
            SampleFile    = $patternHits[0].File
            SampleLine    = $patternHits[0].LineNum
        })
        $severityCounts[$pattern.Severity]++
        if (-not $categoryCounts.ContainsKey($pattern.Category)) {
            $categoryCounts[$pattern.Category] = 0
        }
        $categoryCounts[$pattern.Category]++
    }
}

# Sort findings by severity
$severityOrder = @{ Critical = 0; High = 1; Warning = 2; Info = 3 }
$sortedFindings = $findings | Sort-Object { $severityOrder[$_.Severity] }

#endregion

#region --- Report Output ---

$report = [System.Text.StringBuilder]::new()

function Out-Report {
    param([string]$Text, [string]$Color = 'White')
    [void]$report.AppendLine($Text)
    Write-Host $Text -ForegroundColor $Color
}

Out-Report "====================================================================="  Cyan
Out-Report "  MDI SENSOR HEALTH REPORT"                                             Cyan
Out-Report "====================================================================="  Cyan
Out-Report "  Sensor Name    : $SensorName"                                         White
Out-Report "  Report Date    : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"          White
Out-Report "  Log Path       : $LogPath"                                            White
Out-Report "  Files Analyzed : $($logFiles.Count)"                                  White
Out-Report "  Total Lines    : $totalLines"                                         White
Out-Report "  Parsed Lines   : $parsedLines"                                        White
if ($HoursBack -gt 0) {
    Out-Report "  Time Filter    : Last $HoursBack hours (skipped $skippedByTime entries)" White
}
if ($firstTimestamp) {
    Out-Report "  Log Start      : $($firstTimestamp.ToString('yyyy-MM-dd HH:mm:ss'))" White
}
if ($lastTimestamp) {
    Out-Report "  Log End        : $($lastTimestamp.ToString('yyyy-MM-dd HH:mm:ss'))" White
}
Out-Report "====================================================================="  Cyan
Out-Report ""

# ── Overall Health Score ──
$overallHealth = 'HEALTHY'
$healthColor = 'Green'
if ($severityCounts.Critical -gt 0) {
    $overallHealth = 'CRITICAL'
    $healthColor = 'Red'
} elseif ($severityCounts.High -gt 0) {
    $overallHealth = 'UNHEALTHY'
    $healthColor = 'Red'
} elseif ($severityCounts.Warning -gt 0) {
    $overallHealth = 'DEGRADED'
    $healthColor = 'Yellow'
}

Out-Report "  OVERALL STATUS: $overallHealth" $healthColor
Out-Report ""

# ── Log Level Summary ──
Out-Report "---------------------------------------------------------------------" DarkGray
Out-Report "  LOG LEVEL SUMMARY" Cyan
Out-Report "---------------------------------------------------------------------" DarkGray
Out-Report "    Errors  : $($levelCounts.Error)"   $(if ($levelCounts.Error -gt 0) { 'Red' } else { 'Green' })
Out-Report "    Warnings: $($levelCounts.Warn)"    $(if ($levelCounts.Warn -gt 0) { 'Yellow' } else { 'Green' })
Out-Report "    Fatal   : $($levelCounts.Fatal)"   $(if ($levelCounts.Fatal -gt 0) { 'Red' } else { 'Green' })
Out-Report "    Info    : $($levelCounts.Info)"     White
Out-Report "    Debug   : $($levelCounts.Debug)"    Gray
Out-Report ""

# ── Findings Summary ──
Out-Report "---------------------------------------------------------------------" DarkGray
Out-Report "  FINDINGS SUMMARY" Cyan
Out-Report "---------------------------------------------------------------------" DarkGray
Out-Report "    Critical : $($severityCounts.Critical)" $(if ($severityCounts.Critical -gt 0) { 'Red' } else { 'Green' })
Out-Report "    High     : $($severityCounts.High)"     $(if ($severityCounts.High -gt 0) { 'Red' } else { 'Green' })
Out-Report "    Warning  : $($severityCounts.Warning)"  $(if ($severityCounts.Warning -gt 0) { 'Yellow' } else { 'Green' })
Out-Report "    Info     : $($severityCounts.Info)"     White
Out-Report ""

if ($categoryCounts.Count -gt 0) {
    Out-Report "  By Category:" White
    foreach ($cat in ($categoryCounts.GetEnumerator() | Sort-Object Value -Descending)) {
        Out-Report "    $($cat.Key): $($cat.Value) finding(s)" White
    }
    Out-Report ""
}

# ── Detailed Findings ──
if ($sortedFindings.Count -gt 0) {
    Out-Report "=====================================================================" Cyan
    Out-Report "  DETAILED FINDINGS" Cyan
    Out-Report "=====================================================================" Cyan
    Out-Report ""

    $findingNum = 0
    foreach ($f in $sortedFindings) {
        $findingNum++
        $sevTag = Format-SeverityTag -Severity $f.Severity
        $sevColor = switch ($f.Severity) {
            'Critical' { 'Red' }
            'High'     { 'Red' }
            'Warning'  { 'Yellow' }
            default    { 'Gray' }
        }

        Out-Report "  $sevTag #$findingNum - $($f.Name)" $sevColor
        Out-Report "  Category    : $($f.Category)" White
        Out-Report "  Occurrences : $($f.Count)" White
        Out-Report "  First Seen  : $($f.FirstSeen)" White
        Out-Report "  Last Seen   : $($f.LastSeen)" White
        Out-Report "  Description : $($f.Description)" White
        Out-Report "  Remediation : $($f.Remediation)" Yellow
        Out-Report "  Sample      : $($f.SampleFile):$($f.SampleLine)" Gray
        if ($f.SampleMessage.Length -gt 200) {
            Out-Report "  Message     : $($f.SampleMessage.Substring(0, 200))..." Gray
        } else {
            Out-Report "  Message     : $($f.SampleMessage)" Gray
        }
        Out-Report "" White
    }
} else {
    Out-Report "  No known issue patterns detected in the logs." Green
    Out-Report ""
}

# ── gMSA Summary ──
Out-Report "---------------------------------------------------------------------" DarkGray
Out-Report "  gMSA STATUS" Cyan
Out-Report "---------------------------------------------------------------------" DarkGray
if ($gmsaLines.Count -eq 0) {
    Out-Report "    No gMSA-related entries found in logs." Yellow
    Out-Report "    (This may mean gMSA is not configured, or logs don't cover gMSA events)" Yellow
} else {
    $gmsaSuccess = ($gmsaLines | Where-Object { $_.Message -match 'IsSuccess\s*=\s*True|success' }).Count
    $gmsaFailure = ($gmsaLines | Where-Object { $_.Message -match 'IsSuccess\s*=\s*False|fail|error' }).Count
    $gmsaOther = $gmsaLines.Count - $gmsaSuccess - $gmsaFailure
    Out-Report "    Total gMSA entries : $($gmsaLines.Count)" White
    Out-Report "    Successes          : $gmsaSuccess" $(if ($gmsaSuccess -gt 0) { 'Green' } else { 'Yellow' })
    Out-Report "    Failures           : $gmsaFailure" $(if ($gmsaFailure -gt 0) { 'Red' } else { 'Green' })
    Out-Report "    Other              : $gmsaOther" Gray
}
Out-Report ""

# ── Domain Detection Summary ──
Out-Report "---------------------------------------------------------------------" DarkGray
Out-Report "  DOMAIN DETECTION" Cyan
Out-Report "---------------------------------------------------------------------" DarkGray
if ($domainLines.Count -eq 0) {
    Out-Report "    No domain-related entries found." Gray
} else {
    Out-Report "    Found $($domainLines.Count) domain-related log entries." White
    # Extract unique domain references
    $domainRefs = @{}
    foreach ($dl in $domainLines) {
        $msg = $dl.Message
        if ($msg -match '(?:domain|DomainName|ForestName|SensorDomain)[=:\s]+[''"]?([A-Za-z0-9\.\-]+\.[A-Za-z]+)') {
            $dom = $Matches[1]
            if (-not $domainRefs.ContainsKey($dom)) { $domainRefs[$dom] = 0 }
            $domainRefs[$dom]++
        }
    }
    if ($domainRefs.Count -gt 0) {
        Out-Report "    Domains referenced in logs:" White
        foreach ($d in ($domainRefs.GetEnumerator() | Sort-Object Value -Descending)) {
            Out-Report "      - $($d.Key) ($($d.Value) references)" White
        }
        if ($domainRefs.Count -gt 1) {
            Out-Report "    ** Multiple domains detected - verify sensor is mapped to the correct domain in the MDI portal **" Yellow
        }
    }
}
Out-Report ""

# ── Top Errors ──
if ($uniqueErrors.Count -gt 0) {
    Out-Report "---------------------------------------------------------------------" DarkGray
    Out-Report "  TOP ERRORS (by frequency)" Cyan
    Out-Report "---------------------------------------------------------------------" DarkGray
    $topErrors = $uniqueErrors.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15
    foreach ($e in $topErrors) {
        Out-Report "    [$($e.Value)x] $($e.Key)" Red
    }
    Out-Report ""
}

# ── Top Warnings ──
if ($uniqueWarnings.Count -gt 0) {
    Out-Report "---------------------------------------------------------------------" DarkGray
    Out-Report "  TOP WARNINGS (by frequency)" Cyan
    Out-Report "---------------------------------------------------------------------" DarkGray
    $topWarnings = $uniqueWarnings.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10
    foreach ($w in $topWarnings) {
        Out-Report "    [$($w.Value)x] $($w.Key)" Yellow
    }
    Out-Report ""
}

# ── Recommendations ──
Out-Report "=====================================================================" Cyan
Out-Report "  RECOMMENDED NEXT STEPS" Cyan
Out-Report "=====================================================================" Cyan

$recommendations = [System.Collections.ArrayList]::new()

# Build recommendations based on findings
$foundNames = $sortedFindings | ForEach-Object { $_.Name }

if ($foundNames -contains 'gMSA_RetrievalFailure' -or $foundNames -contains 'gMSA_AccountNotFound') {
    [void]$recommendations.Add("1. [PRIORITY] Fix gMSA authentication - this is likely the root cause of multiple other failures.")
    [void]$recommendations.Add("   - Run Test-MDIGmsaHealth.ps1 on the affected DC")
    [void]$recommendations.Add("   - Verify PrincipalsAllowedToRetrieveManagedPassword includes the DC")
    [void]$recommendations.Add("   - Run: Test-ADServiceAccount -Identity <gMSA-name>")
}

if ($foundNames -contains 'LDAP_AuthFailure' -or $foundNames -contains 'LDAP_ConnectionFailure') {
    [void]$recommendations.Add("2. [PRIORITY] Resolve LDAP connectivity/authentication issues.")
    [void]$recommendations.Add("   - If gMSA is failing, fix that first (LDAP auth depends on it)")
    [void]$recommendations.Add("   - Check ports 389/636 connectivity")
}

if ($foundNames -contains 'Audit_NotEnabled' -or $foundNames -contains 'Audit_PolicyMismatch') {
    [void]$recommendations.Add("3. Validate Advanced Audit Policy configuration.")
    [void]$recommendations.Add("   - Run Test-MDIAdvancedAudit.ps1 on the affected DC")
    [void]$recommendations.Add("   - Run: auditpol /get /category:*")
    [void]$recommendations.Add("   - Note: If LDAP auth is failing, the portal may report auditing as disabled because it cannot query the DC")
}

if ($foundNames -contains 'NNR_LowSuccessRate' -or $foundNames -contains 'NNR_Failure') {
    [void]$recommendations.Add("4. Investigate name resolution issues.")
    [void]$recommendations.Add("   - Run Test-MDINameResolution.ps1 on the affected DC")
    [void]$recommendations.Add("   - If legacy protocols (SMBv1, NetBIOS, LLMNR) are intentionally disabled, consider if low NNR is expected")
    [void]$recommendations.Add("   - Check DNS reverse lookup zones")
}

if ($foundNames -contains 'Domain_DetectionMismatch' -or $foundNames -contains 'Domain_ForestRootDetection') {
    [void]$recommendations.Add("5. Investigate domain mapping discrepancy.")
    [void]$recommendations.Add("   - Sensor may be reporting as forest root domain instead of child domain")
    [void]$recommendations.Add("   - Check MDI portal sensor configuration")
    [void]$recommendations.Add("   - Verify forest trust relationships")
}

if ($foundNames -contains 'ETW_CaptureFailure') {
    [void]$recommendations.Add("6. Fix network capture (ETW) issues - sensor cannot monitor traffic without this.")
    [void]$recommendations.Add("   - Verify Npcap driver is installed and functioning")
    [void]$recommendations.Add("   - Restart the MDI sensor service")
}

if ($foundNames -contains 'Cert_CloudConnectivity') {
    [void]$recommendations.Add("7. Fix cloud connectivity - sensor cannot report to MDI portal.")
    [void]$recommendations.Add("   - Check proxy/firewall settings for *.atp.azure.com")
    [void]$recommendations.Add("   - Verify internet connectivity from the DC")
}

if ($recommendations.Count -eq 0) {
    [void]$recommendations.Add("  No critical recommendations. Sensor logs appear healthy.")
    [void]$recommendations.Add("  Continue monitoring via the MDI portal for any new alerts.")
}

foreach ($rec in $recommendations) {
    Out-Report "  $rec" White
}

Out-Report ""
Out-Report "=====================================================================" Cyan
Out-Report "  END OF REPORT" Cyan
Out-Report "=====================================================================" Cyan

#endregion

#region --- File Output ---

# HTML encoding helper that works in both PowerShell 5.1 and 7+ without System.Web dependency
function ConvertTo-HtmlEncoded {
    param([string]$Text)
    return $Text.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;').Replace("'", '&#39;')
}

if ($OutputPath) {
    $reportText = $report.ToString()

    if ($OutputFormat -eq 'Html') {
        $htmlContent = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>MDI Sensor Health Report - $SensorName</title>
<style>
body { font-family: 'Consolas', 'Courier New', monospace; background: #1e1e1e; color: #d4d4d4; padding: 20px; }
h1 { color: #569cd6; }
h2 { color: #4ec9b0; border-bottom: 1px solid #333; padding-bottom: 5px; }
.critical { color: #f44747; font-weight: bold; }
.high { color: #f44747; }
.warning { color: #cca700; }
.info { color: #608b4e; }
.healthy { color: #608b4e; font-size: 1.4em; font-weight: bold; }
.unhealthy { color: #f44747; font-size: 1.4em; font-weight: bold; }
.degraded { color: #cca700; font-size: 1.4em; font-weight: bold; }
pre { background: #2d2d2d; padding: 15px; border-radius: 5px; overflow-x: auto; white-space: pre-wrap; }
.finding { background: #2d2d2d; padding: 15px; margin: 10px 0; border-left: 4px solid #569cd6; border-radius: 3px; }
.finding.sev-critical { border-left-color: #f44747; }
.finding.sev-high { border-left-color: #f44747; }
.finding.sev-warning { border-left-color: #cca700; }
.finding.sev-info { border-left-color: #608b4e; }
.remediation { color: #cca700; margin-top: 8px; }
table { border-collapse: collapse; margin: 10px 0; }
td, th { padding: 5px 15px; border: 1px solid #444; text-align: left; }
th { background: #333; }
</style>
</head>
<body>
<h1>MDI Sensor Health Report</h1>
<table>
<tr><th>Sensor</th><td>$SensorName</td></tr>
<tr><th>Report Date</th><td>$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</td></tr>
<tr><th>Log Path</th><td>$LogPath</td></tr>
<tr><th>Files Analyzed</th><td>$($logFiles.Count)</td></tr>
<tr><th>Total Lines</th><td>$totalLines</td></tr>
$(if ($firstTimestamp) { "<tr><th>Log Start</th><td>$($firstTimestamp.ToString('yyyy-MM-dd HH:mm:ss'))</td></tr>" })
$(if ($lastTimestamp) { "<tr><th>Log End</th><td>$($lastTimestamp.ToString('yyyy-MM-dd HH:mm:ss'))</td></tr>" })
</table>

<h2>Overall Status</h2>
<p class="$(switch ($overallHealth) { 'HEALTHY' { 'healthy' } 'CRITICAL' { 'unhealthy' } 'UNHEALTHY' { 'unhealthy' } 'DEGRADED' { 'degraded' } })">$overallHealth</p>

<h2>Log Level Summary</h2>
<table>
<tr><th>Level</th><th>Count</th></tr>
<tr><td class="$(if ($levelCounts.Error -gt 0) { 'high' })">Errors</td><td>$($levelCounts.Error)</td></tr>
<tr><td class="$(if ($levelCounts.Warn -gt 0) { 'warning' })">Warnings</td><td>$($levelCounts.Warn)</td></tr>
<tr><td class="$(if ($levelCounts.Fatal -gt 0) { 'critical' })">Fatal</td><td>$($levelCounts.Fatal)</td></tr>
<tr><td>Info</td><td>$($levelCounts.Info)</td></tr>
</table>

<h2>Findings ($($sortedFindings.Count) total)</h2>
"@
        foreach ($f in $sortedFindings) {
            $sevClass = "sev-$($f.Severity.ToLower())"
            $htmlContent += @"
<div class="finding $sevClass">
<strong class="$($f.Severity.ToLower())">[$($f.Severity.ToUpper())] $($f.Name)</strong><br>
<strong>Category:</strong> $($f.Category) | <strong>Occurrences:</strong> $($f.Count)<br>
<strong>First:</strong> $($f.FirstSeen) | <strong>Last:</strong> $($f.LastSeen)<br>
<strong>Description:</strong> $($f.Description)<br>
<div class="remediation"><strong>Remediation:</strong> $($f.Remediation)</div>
<br><em>Sample ($($f.SampleFile):$($f.SampleLine)):</em><br>
<pre>$(ConvertTo-HtmlEncoded $f.SampleMessage.Substring(0, [Math]::Min($f.SampleMessage.Length, 300)))</pre>
</div>
"@
        }

        $htmlContent += @"

<h2>Recommended Next Steps</h2>
<pre>
$($recommendations -join "`n")
</pre>

<h2>Top Errors</h2>
<table>
<tr><th>Count</th><th>Error Message</th></tr>
"@
        foreach ($e in ($uniqueErrors.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15)) {
            $htmlContent += "<tr><td>$($e.Value)</td><td class='high'>$(ConvertTo-HtmlEncoded $e.Key)</td></tr>`n"
        }
        $htmlContent += "</table>`n</body>`n</html>"

        $htmlContent | Out-File -FilePath $OutputPath -Encoding UTF8
        Write-Host "`nHTML report written to: $OutputPath" -ForegroundColor Green
    }
    else {
        $reportText | Out-File -FilePath $OutputPath -Encoding UTF8
        Write-Host "`nText report written to: $OutputPath" -ForegroundColor Green
    }
}

#endregion

# Return a summary object for pipeline use
[PSCustomObject]@{
    SensorName       = $SensorName
    OverallHealth    = $overallHealth
    TotalLines       = $totalLines
    ParsedLines      = $parsedLines
    LogStart         = $firstTimestamp
    LogEnd           = $lastTimestamp
    TotalFindings    = $sortedFindings.Count
    CriticalCount    = $severityCounts.Critical
    HighCount        = $severityCounts.High
    WarningCount     = $severityCounts.Warning
    InfoCount        = $severityCounts.Info
    ErrorLogEntries  = $levelCounts.Error
    WarnLogEntries   = $levelCounts.Warn
    FatalLogEntries  = $levelCounts.Fatal
    Findings         = $sortedFindings
    GmsaEntries      = $gmsaLines.Count
    DomainEntries    = $domainLines.Count
}
