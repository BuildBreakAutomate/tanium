<#
.SYNOPSIS
	Invoke-NemesIISScan collects potential NemesIIS exploitation indicators and writes a conclusion artifact.
	# LICENSE #
	Copyright (C) 2026 - Brent Henderson - Build Break Automate LLC. - https://buildbreakautomate.com
	Need help with implementation? Contact me at https://buildbreakautomate.com/index.php/need-help/ for implementation / consulting services.
	Always happy to meet new people; add me on LinkedIn at https://www.linkedin.com/in/brentmhenderson/.
	This program is free software: you can redistribute it and/or modify it under the terms of the GNU Lesser General Public License as published 
	by the Free Software Foundation, either version 3 of the License, or any later version. This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
	You should have received a copy of the GNU Lesser General Public License along with this program. If not, see <http://www.gnu.org/licenses/>.
.DESCRIPTION
    Invoke-NemesIISScan executes the supplied NemesIIS indicator collection as a Tanium Core package.
    Publishes a fixed conclusion and a descriptive Folder Contents summary.
    Includes HTTPERR and bounded process creation event hunting for CVE-2026-142748.
    Behavioral indicators are leads, not proof; no secrets or command lines are collected.
.PARAMETER LookbackDays
    IIS log file modification lookback, 1-365 days. Defaults to 14.
.PARAMETER ScanTimeoutSeconds
    Cooperative collection runtime, 15-3600 seconds. Defaults to 240.
.OUTPUTS
    Fixed evidence artifact plus a UTC-stamped summary under artifacts\summaries.
    A conclusion text file in C:\ProgramData\brk\artifacts.
    The file contains execution metadata and the original four-column sensor results.
    Exit codes: 0 = completed (with or without findings), 1 = execution error,
                2 = incomplete collection, 3 = concurrent execution.
.NOTES
    Version  : 1.1.2
    Platform : Windows with IIS (local W3C, HTTPERR and process event logging)
    Host     : Windows PowerShell 5.1, SYSTEM (native or WOW64)
    Encoding : ASCII, no BOM
    Target IIS hosts. No indicators is not evidence that a host is uncompromised.
    The collection budget is cooperative; use a larger Tanium action timeout.
#>

#Requires -Version 5.1

param(
    [string]$LookbackDays = '14',
    [string]$ScanTimeoutSeconds = '240'
)

##*=============================================
##* Begin: Variable Initialization
##*=============================================

## Variables: Preference settings

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

## Variables: Package constants

$PackageVersion = '1.1.2'
$D              = '~'
$NONE           = 'None'
$ARTIFACT_ROOT  = 'C:\ProgramData\brk\artifacts'
$SUMMARY_ROOT   = Join-Path $ARTIFACT_ROOT 'summaries'
$PREFIX         = 'nemesiis'
$ARTIFACT_NAMES = @(
    'indicators-found'
    'no-indicators'
    'incomplete'
    'indicators-found-incomplete'
    'error'
    'in-progress'
)
$MUTEX_NAME = 'Global\brk-NemesIIS-Scan'

## Variables: Execution state

$startedUtc  = [datetime]::UtcNow
$runId       = [guid]::NewGuid().ToString('N')
$mutex       = $null
$ownsMutex   = $false
$invalidated = $false
$published   = $false
$exitCode    = 1
$rows        = @()
$conclusion  = 'error'
$effectiveDays    = $NONE
$effectiveRuntime = $NONE

##*=============================================
##* End: Variable Initialization
##*=============================================

##*=============================================
##* Begin: Function Declarations
##*=============================================

# Begin Region : Convert-CoreNumericParameter
function Convert-CoreNumericParameter {
    <#
    .Synopsis
        Deserializes and validates a numeric Tanium Core package parameter.
    .Description
        Decodes the URL-encoded string once, trims surrounding whitespace,
        and accepts only an ASCII decimal integer within the allowed range.
        Missing, unresolved, malformed and out-of-range values are rejected.
        Plain numeric strings remain supported for local execution.
    .Example
        PS C:\> Convert-CoreNumericParameter -Value '%31%34' -Name 'LookbackDays' -Minimum 1 -Maximum 365
        14
    #>
    param(
        [string]$Value,
        [string]$Name,
        [int]$Minimum,
        [int]$Maximum
    )

    $decoded = [System.Uri]::UnescapeDataString($Value).Trim()
    $number  = 0
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    if ($decoded -notmatch '^[0-9]+$' -or
        -not [int]::TryParse($decoded, [System.Globalization.NumberStyles]::None, $culture, [ref]$number) -or
        $number -lt $Minimum -or $number -gt $Maximum) {
        throw "$Name must be between $Minimum and $Maximum."
    }
    return $number
}
# End Region : Convert-CoreNumericParameter

# Begin Region : Get-SummaryMetric
function Get-SummaryMetric {
    <#
    .Synopsis
        Derives filename-safe counts from returned collector rows.
    .Description
        Counts only recognized result types. Hit totals sum reported matches,
        not unique requests or incidents. File counts deduplicate evidence paths.
        Version counts include only explicit below/at-or-above-floor rows.
    .Example
        PS C:\> Get-SummaryMetric -Prefix 'iis-webroot' -Rows @('Recent Web Root Change~C:\site\test.aspx~512~None')
        1-files
    #>
    param([string]$Prefix, [string[]]$Rows = @())

    $hits = [long]0
    $below = [long]0
    $assessed = [long]0
    $paths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $hitTypes = @()
    switch ($Prefix) {
        'nemesiis' { $hitTypes = @('Command Output File','GodPotato Drop','IIS Log Exploit Request','IIS Log Output Read-Back','IIS Log Suspicious Request','HTTPERR Exploit Request','HTTPERR Output Read-Back','HTTPERR Suspicious Request','Suspicious IIS Child Process') }
        'iis2bleed' { $hitTypes = @('Correlated IIS2Bleed Indicator','Suspicious Partial Response','Suspicious Range Header') }
    }

    foreach ($row in $Rows) {
        $fields = $row -split '~', 4
        if ($fields.Count -ne 4) { throw 'Invalid collector row in summary.' }
        $type = $fields[0]
        if ($hitTypes -contains $type) {
            $count = [long]0
            if (-not [long]::TryParse($fields[2], [Globalization.NumberStyles]::None, $culture, [ref]$count) -or $count -lt 0) {
                throw 'Invalid indicator count in summary.'
            }
            $hits += $count
        }
        if ($type -eq 'Below Fixed Build') { $below++; $assessed++ }
        elseif ($type -eq 'At Or Above Fixed Build') { $assessed++ }
        if (($Prefix -eq 'iis-webroot' -and $type -eq 'Recent Web Root Change') -or
            ($Prefix -eq 'iis-machinekey' -and $type -eq 'Explicit Machine Key')) {
            [void]$paths.Add($fields[1])
        }
    }

    $h = $hits.ToString($culture)
    $b = $below.ToString($culture)
    $a = $assessed.ToString($culture)
    $p = $paths.Count.ToString($culture)
    switch ($Prefix) {
        'nemesiis'          { return "$h-hits" }
        'nemesiis-exposure' { return "$b-below-floor-$a-assessed-binaries" }
        'iis-webroot'       { return "$p-files" }
        'iis-machinekey'    { return "$p-configs" }
        'iis2bleed'         { return "$h-hits-$b-below-floor-$a-assessed-builds" }
        default            { throw 'Unknown summary prefix.' }
    }
}
# End Region : Get-SummaryMetric

# Begin Region : Get-SummaryFileName
function Get-SummaryFileName {
    <#
    .Synopsis
        Builds a descriptive, UTC-stamped filename from controlled values.
    .Description
        Error and in-progress states omit counts because no complete result is available.
    .Example
        PS C:\> Get-SummaryFileName 'nemesiis' 'no-indicators' @('None~None~None~None') ([datetime]::UtcNow)
    #>
    param([string]$Prefix, [string]$Conclusion, [string[]]$Rows, [datetime]$Timestamp)
    $stamp = $Timestamp.ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    if ($Conclusion -in @('error','in-progress')) { return "$Prefix-$Conclusion-$stamp.txt" }
    $metric = Get-SummaryMetric -Prefix $Prefix -Rows $Rows
    return "$Prefix-$Conclusion-$metric-$stamp.txt"
}
# End Region : Get-SummaryFileName

# Begin Region : Remove-SummaryArtifacts
function Remove-SummaryArtifacts {
    <#
    .Synopsis
        Removes only summary files belonging to this package's exact state namespace.
    .Description
        Anchored patterns distinguish nemesiis from nemesiis-exposure. No recursive
        cleanup or broad prefix wildcard deletion is performed. Call under the mutex.
    .Example
        PS C:\> Remove-SummaryArtifacts -States @('in-progress')
    #>
    param([string[]]$States)
    $statePattern = (($States | ForEach-Object { [regex]::Escape($_) }) -join '|')
    $metricPattern = switch ($PREFIX) {
        'nemesiis'          { '[0-9]+-hits' }
        'nemesiis-exposure' { '[0-9]+-below-floor-[0-9]+-assessed-binaries' }
        'iis-webroot'       { '[0-9]+-files' }
        'iis-machinekey'    { '[0-9]+-configs' }
        'iis2bleed'         { '[0-9]+-hits-[0-9]+-below-floor-[0-9]+-assessed-builds' }
        default            { throw 'Unknown summary prefix.' }
    }
    $pattern = '^' + [regex]::Escape($PREFIX) + '-(?:' + $statePattern + ')-(?:' + $metricPattern + '-)?[0-9]{8}T[0-9]{6}Z\.txt$'
    foreach ($file in [IO.Directory]::EnumerateFiles($SUMMARY_ROOT, '*.txt', [IO.SearchOption]::TopDirectoryOnly)) {
        if ([IO.Path]::GetFileName($file) -match $pattern) { [IO.File]::Delete($file) }
    }
}
# End Region : Remove-SummaryArtifacts

# Begin Region : Publish-ArtifactPair
function Publish-ArtifactPair {
    <#
    .Synopsis
        Publishes the descriptive summary and the fixed evidence artifact.
    .Description
        Stages both files, then publishes each with a same-directory atomic rename.
        The fixed artifact is the commit marker. If its publication fails, remove
        only the summary created by this invocation. The two renames are not a
        cross-directory transaction; verify action status and timestamps.
    .Example
        PS C:\> Publish-ArtifactPair -Path $path -Lines $lines -Conclusion 'no-indicators' -Rows $rows -Timestamp ([datetime]::UtcNow)
    #>
    param([string]$Path, [string[]]$Lines, [string]$Conclusion, [string[]]$Rows, [datetime]$Timestamp)

    $summaryName = Get-SummaryFileName -Prefix $PREFIX -Conclusion $Conclusion -Rows $Rows -Timestamp $Timestamp
    $summaryPath = Join-Path $SUMMARY_ROOT $summaryName
    $summaryTemp = Join-Path $SUMMARY_ROOT ('.' + $PREFIX + '-' + $runId + '.tmp')
    $evidenceTemp = Join-Path $ARTIFACT_ROOT ('.' + $PREFIX + '-' + $runId + '.tmp')
    $summaryPublished = $false
    $committed = $false
    $summaryLines = @(
        "Conclusion=$Conclusion"
        "RunId=$runId"
        ('PublishedUTC=' + $Timestamp.ToString('o'))
        ('EvidenceArtifact=' + [IO.Path]::GetFileName($Path))
        "SummaryFile=$summaryName"
    )
    try {
        [IO.File]::WriteAllLines($summaryTemp, [string[]]$summaryLines, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllLines($evidenceTemp, [string[]](@($Lines[0], "SummaryFile=$summaryName") + @($Lines | Select-Object -Skip 1)), [Text.Encoding]::ASCII)
        [IO.File]::Move($summaryTemp, $summaryPath)
        $summaryPublished = $true
        [IO.File]::Move($evidenceTemp, $Path)
        $committed = $true
    } finally {
        if ($summaryPublished -and -not $committed) { [IO.File]::Delete($summaryPath) }
        if ([IO.File]::Exists($summaryTemp)) { [IO.File]::Delete($summaryTemp) }
        if ([IO.File]::Exists($evidenceTemp)) { [IO.File]::Delete($evidenceTemp) }
    }
}
# End Region : Publish-ArtifactPair

# Begin Region : Write-ConclusionArtifact
function Write-ConclusionArtifact {
    <#
    .Synopsis
        Publishes a NemesIIS conclusion artifact.
    .Description
        Writes an ASCII temporary file and renames it in the same directory.
        A reader will not observe a partially written conclusion file.
    .Example
        PS C:\> Write-ConclusionArtifact -Conclusion 'no-indicators' -Rows @('None~None~None~None')
    #>
    param(
        [string]$Conclusion,
        [string[]]$Rows = @()
    )

    $path = Join-Path $ARTIFACT_ROOT ('nemesiis-{0}.txt' -f $Conclusion)
    $publishedUtc = [datetime]::UtcNow
    $end = if ($Conclusion -eq 'in-progress') { $NONE } else { $publishedUtc.ToString('o') }

    $lines = @(
        "Conclusion=$Conclusion"
        "ComputerName=$env:COMPUTERNAME"
        "PackageVersion=$PackageVersion"
        "RunId=$runId"
        "StartedUTC=$($startedUtc.ToString('o'))"
        "FinishedUTC=$end"
        "LookbackDays=$effectiveDays"
        "ScanTimeoutSeconds=$effectiveRuntime"
        ''
        'Type~Evidence~Hits~LastSeen'
    ) + @($Rows)

    Publish-ArtifactPair -Path $path -Lines $lines -Conclusion $Conclusion -Rows $Rows -Timestamp $publishedUtc
}
# End Region : Write-ConclusionArtifact

# Begin Region : Get-NemesIISIndicators
function Get-NemesIISIndicators {
    <#
    .Synopsis
        Collects the supplied NemesIIS indicators.
    .Description
        Returns the original four-column sensor rows. The caller publishes the conclusion.
    .Example
        PS C:\> Get-NemesIISIndicators -LookbackDays 14 -RuntimeSeconds 240
    #>
    [CmdletBinding()]
    param([string]$LookbackDays, [int]$RuntimeSeconds)

    ##*=============================================
    ##* Begin: Variable Initialization
    ##*=============================================

    ## Variables: Preference settings

    $ErrorActionPreference = 'Stop'
    $ProgressPreference    = 'SilentlyContinue'

    ## Variables: Sensor constants

    $D                   = '~'
    $NONE                = 'None'
    $DEFAULT_LOOKBACK    = 14
    $MAX_LOOKBACK        = 365
    $MAX_RUNTIME         = $RuntimeSeconds
    $MAX_DROPPED_FILES   = 20
    $MAX_EVIDENCE_LENGTH = 500
    $CHECK_INTERVAL      = 1024
    $REGEX_TIMEOUT       = 250
    $MAX_PROCESS_EVENTS  = 20000

    ## Variables: Collection settings

    $timer       = [System.Diagnostics.Stopwatch]::StartNew()
    $rows        = New-Object 'System.Collections.Generic.List[string]'
    $timedOut    = $false
    $tempDir     = Join-Path $env:windir 'Temp'
    $system32    = Join-Path $env:windir 'System32'
    $sysnative   = Join-Path $env:windir 'Sysnative'
    $isWOW64     = [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
    $nativeDir   = if ($isWOW64) { $sysnative } else { $system32 }
    $configPath  = Join-Path $nativeDir 'inetsrv\config\applicationHost.config'
    $defaultLogs = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
    $culture     = [System.Globalization.CultureInfo]::InvariantCulture

    ## Variables: Indicator patterns

    $dropPattern     = '^o_[a-z0-9]{6}\.txt$'
    $exploitPattern  = '(/\.\.\.){7,8}/Windows/WinSxS/[^/\s]*aspnet_webadmin_b03f5f7f11d50a3a|Shared[+\s]Sub[+\s]New.*HttpContext\.Current\.Response|Sub[+\s]R\(__ctrl\)[+\s]#Const[+\s]P=1'
    $readbackPattern = '/o_[a-z0-9]{6}\.txt'

    $regexOptions = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled, CultureInvariant'
    $regexTimeout = [TimeSpan]::FromMilliseconds($REGEX_TIMEOUT)
    $rxExploit    = [regex]::new($exploitPattern, $regexOptions, $regexTimeout)
    $rxReadback   = [regex]::new($readbackPattern, $regexOptions, $regexTimeout)

    # Additional request hunting leads. Require co-occurrence to reduce benign URL matches.
    $rxTraversal = [regex]::new('(?:[\\/]|%2f|%5c)(?:\.{2,}|(?:%2e){2,})(?:[\\/]|%2f|%5c)', $regexOptions, $regexTimeout)
    $rxQuote     = [regex]::new('%(?:25)?(?:22|27|e2%80%9[89cd]|ef%bc%8[27])|%u(?:201[89cd]|ff0[27])', $regexOptions, $regexTimeout)
    $rxSeparator = [regex]::new('%(?:25)?(?:0a|0d|e2%80%a[89])|%u202[89]', $regexOptions, $regexTimeout)
    $rxCookieless = [regex]::new('\(X\(A\)\)', $regexOptions, $regexTimeout)
    $rxWinSxS    = [regex]::new('winsxs', $regexOptions, $regexTimeout)
    $suspiciousChildren = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'sqlps.exe', 'certutil.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'rundll32.exe', 'regsvr32.exe', 'whoami.exe', 'net.exe', 'net1.exe', 'ipconfig.exe', 'netstat.exe', 'tasklist.exe', 'route.exe', 'hostname.exe')

    ##*=============================================
    ##* End: Variable Initialization
    ##*=============================================

    ##*=============================================
    ##* Begin: Function Declarations
    ##*=============================================

    # Begin Region : Get-IsoUtc
    function Get-IsoUtc {
        <#
        .Synopsis
            Converts a datetime value to an ISO 8601 UTC string.
        .Description
            Returns the UTC timestamp using invariant culture, or 'None' when unavailable.
        .Example
            PS C:\> Get-IsoUtc (Get-Date)
            2026-12-09T14:05:12Z
        #>
        param($Value)
        if ($Value -is [datetime]) {
            return $Value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss'Z'", $culture)
        }
        return $NONE
    }
    # End Region : Get-IsoUtc

    # Begin Region : Resolve-NativePath
    function Resolve-NativePath {
        <#
        .Synopsis
            Resolves environment variables and native System32 paths.
        .Description
            Maps System32 to Sysnative when invoked by a 32-bit process on a 64-bit operating system.
        .Example
            PS C:\> Resolve-NativePath -Path '%SystemRoot%\System32\LogFiles'
        #>
        param([string]$Path)
        $resolved = [Environment]::ExpandEnvironmentVariables($Path)
        if ($isWOW64 -and ($resolved.Equals($system32, [StringComparison]::OrdinalIgnoreCase) -or
            $resolved.StartsWith("$system32\", [StringComparison]::OrdinalIgnoreCase))) {
            return ($sysnative + $resolved.Substring($system32.Length))
        }
        return $resolved
    }
    # End Region : Resolve-NativePath

    # Begin Region : Add-SensorRow
    function Add-SensorRow {
        <#
        .Synopsis
            Appends a four-column row to the sensor result collection.
        .Description
            Sanitizes evidence to prevent embedded delimiters, line breaks, and non-ASCII characters
            from breaking the Tanium output contract. Missing values return 'None'.
        .Example
            PS C:\> Add-SensorRow -Type 'Scan Incomplete' -Evidence 'Unable to read IIS configuration.'
        #>
        param(
            [string]$Type,
            [string]$Evidence = $NONE,
            [string]$Hits     = $NONE,
            [string]$LastSeen = $NONE
        )

        $Evidence = ($Evidence -replace '[~\r\n\t]+', ' ' -replace '[^\x20-\x7E]', '?').Trim()
        if (-not $Evidence) { $Evidence = $NONE }
        if ($Evidence.Length -gt $MAX_EVIDENCE_LENGTH) {
            $Evidence = $Evidence.Substring(0, $MAX_EVIDENCE_LENGTH)
        }

        $row = @($Type, $Evidence, $Hits, $LastSeen)
        $rows.Add(($row -join $D))
    }
    # End Region : Add-SensorRow

    # Begin Region : Get-IISLogTimestamp
    function Get-IISLogTimestamp {
        <#
        .Synopsis
            Extracts a UTC datetime from a W3C log entry.
        .Description
            Uses the date and time field positions advertised by the active #Fields directive.
            Returns no value when either field is absent or invalid.
        .Example
            PS C:\> Get-IISLogTimestamp -Line '2026-12-09 14:05:12 GET /' -DateIndex 0 -TimeIndex 1
        #>
        param(
            [string]$Line,
            [int]$DateIndex,
            [int]$TimeIndex
        )

        if ($DateIndex -lt 0 -or $TimeIndex -lt 0) { return }
        $fields = $Line -split '\s+'
        if ($DateIndex -ge $fields.Count -or $TimeIndex -ge $fields.Count) { return }

        $value = '{0} {1}' -f $fields[$DateIndex], $fields[$TimeIndex]
        $stamp = [datetime]::MinValue
        $style = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'

        if ([datetime]::TryParseExact($value, 'yyyy-MM-dd HH:mm:ss', $culture, $style, [ref]$stamp)) {
            return $stamp
        }
    }
    # End Region : Get-IISLogTimestamp

    ##*=============================================
    ##* End: Function Declarations
    ##*=============================================

    ##*=============================================
    ##* Begin: Parameter Validation
    ##*=============================================

    $days = $DEFAULT_LOOKBACK

    try {
        $rawDays = [Uri]::UnescapeDataString($LookbackDays).Trim()
        if ($rawDays -and $rawDays -ne '||LookbackDays||') {
            if ($rawDays -notmatch '^[0-9]+$' -or -not [int]::TryParse($rawDays, [ref]$days) -or
                $days -lt 1 -or $days -gt $MAX_LOOKBACK) {
                throw "LookbackDays must be between 1 and $MAX_LOOKBACK."
            }
        }
    } catch {
        Add-SensorRow -Type 'Invalid Parameter' -Evidence $_.Exception.Message
        foreach ($row in $rows) { Write-Output $row }
        return
    }

    $cutoff = [datetime]::UtcNow.AddDays(-$days)

    ##*=============================================
    ##* End: Parameter Validation
    ##*=============================================

    ##*=============================================
    ##* Begin: Dropped File Detection
    ##*=============================================

    # Indicator 1 : Potential command output files
    # Retain the newest 20 matching files. The extra result is used to detect truncation.

    try {
        $files = @(Get-ChildItem -LiteralPath $tempDir -Filter 'o_??????.txt' -File -Force -ErrorAction Stop |
            Where-Object { $_.Name -match $dropPattern } |
            Sort-Object LastWriteTimeUtc -Descending |
            Select-Object -First ($MAX_DROPPED_FILES + 1))

        foreach ($f in ($files | Select-Object -First $MAX_DROPPED_FILES)) {
            Add-SensorRow -Type 'Command Output File' -Evidence $f.FullName -Hits 1 -LastSeen (Get-IsoUtc $f.LastWriteTimeUtc)
        }

        if ($files.Count -gt $MAX_DROPPED_FILES) {
            Add-SensorRow -Type 'Scan Incomplete' -Evidence "Command output file results limited to $MAX_DROPPED_FILES."
        }
    } catch {
        Add-SensorRow -Type 'Scan Incomplete' -Evidence "Temporary directory enumeration: $($_.Exception.Message)"
    }

    # Indicator 2 : Potential GodPotato drop

    try {
        $gp = Join-Path $tempDir 'gp.exe'
        if (Test-Path -LiteralPath $gp -PathType Leaf -ErrorAction Stop) {
            $f = Get-Item -LiteralPath $gp -Force -ErrorAction Stop
            Add-SensorRow -Type 'GodPotato Drop' -Evidence $f.FullName -Hits 1 -LastSeen (Get-IsoUtc $f.LastWriteTimeUtc)
        }
    } catch {
        Add-SensorRow -Type 'Scan Incomplete' -Evidence "GodPotato indicator inspection: $($_.Exception.Message)"
    }

    ##*=============================================
    ##* End: Dropped File Detection
    ##*=============================================

    ##*=============================================
    ##* Begin: IIS Configuration Discovery
    ##*=============================================

    $dirs = @()

    try {
        if (Test-Path -LiteralPath $configPath -PathType Leaf -ErrorAction Stop) {
            [xml]$config = Get-Content -LiteralPath $configPath -Raw -ErrorAction Stop
            $sites = $config.configuration.'system.applicationHost'.sites
            if ($null -eq $sites) { throw 'Unable to resolve IIS sites from applicationHost.config.' }

            $defaultDir = [string]$sites.siteDefaults.logFile.directory
            if (-not $defaultDir) { $defaultDir = $defaultLogs }

            $dirs += Resolve-NativePath -Path $defaultDir
            foreach ($site in $sites.site) {
                $dir = [string]$site.logFile.directory
                if ($dir) { $dirs += Resolve-NativePath -Path $dir }
            }

            $dirs = @($dirs | Select-Object -Unique)

            # Central logging is outside the supported per-site collection scope.
            $logMode = [string]$config.configuration.'system.applicationHost'.log.centralLogFileMode
            if ($logMode -and $logMode -ne 'Site') {
                Add-SensorRow -Type 'Scan Incomplete' -Evidence "Central IIS logging mode is not supported: $logMode"
            }
        } else {
            Add-SensorRow -Type 'Scan Incomplete' -Evidence "IIS configuration not found: $configPath"
        }
    } catch {
        Add-SensorRow -Type 'Scan Incomplete' -Evidence "IIS configuration inspection: $($_.Exception.Message)"
    }

    ##*=============================================
    ##* End: IIS Configuration Discovery
    ##*=============================================

    ##*=============================================
    ##* Begin: HTTPERR Configuration Discovery
    ##*=============================================

    $httpErrDir = $null
    try {
        $httpKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
        $http = Get-ItemProperty -LiteralPath $httpKey -ErrorAction Stop
        if ($http.EnableErrorLogging -eq 0 -and $null -ne $http.EnableErrorLogging) {
            Add-SensorRow -Type 'Scan Incomplete' -Evidence 'HTTP.sys error logging is disabled.'
        } else {
            $httpRoot = [string]$http.ErrorLoggingDir
            if (-not $httpRoot) { $httpRoot = Join-Path $system32 'LogFiles' }
            $httpErrDir = Resolve-NativePath -Path (Join-Path ([Environment]::ExpandEnvironmentVariables($httpRoot)) 'HTTPERR')
            $dirs = @($dirs + $httpErrDir | Select-Object -Unique)
        }
    } catch {
        Add-SensorRow -Type 'Scan Incomplete' -Evidence "HTTPERR configuration: $($_.Exception.Message)"
    }

    ##*=============================================
    ##* End: HTTPERR Configuration Discovery
    ##*=============================================

    ##*=============================================
    ##* Begin: IIS Process History Inspection
    ##*=============================================

    # Prefer Sysmon, fall back to Security auditing. Inspect bounded event streams, not live PIDs.
    # Direct w3wp.exe children are hunting leads; vbc.exe alone is normal ASP.NET behavior.
    # Report only executable names and event channel, never command lines or machine keys.

    $processSources = @(
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1;    Parent = 'ParentImage';       Child = 'Image' }
        @{ Log = 'Security';                            Id = 4688; Parent = 'ParentProcessName'; Child = 'NewProcessName' }
    )
    $processCovered = $false
    $processDeadline = [math]::Min($MAX_RUNTIME, $timer.Elapsed.TotalSeconds + [math]::Max(5, $MAX_RUNTIME / 3))
    $processReasons = @()
    $lookbackMs = [int64]$days * 86400000

    foreach ($source in $processSources) {
        if ($timer.Elapsed.TotalSeconds -ge $MAX_RUNTIME) { $timedOut = $true; break }
        $reader = $null
        $eventCount = 0
        $usableCount = 0
        $bounded = $false
        $matchesByChild = @{}
        try {
            $channel = Get-WinEvent -ListLog $source.Log -ErrorAction Stop
            if (-not $channel.IsEnabled) { throw 'Event channel is disabled.' }
            $xpath = '*[System[(EventID={0}) and TimeCreated[timediff(@SystemTime) <= {1}]]]' -f $source.Id, $lookbackMs
            $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($source.Log, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
            $query.ReverseDirection = $true
            $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
            while ($true) {
                if ($timer.Elapsed.TotalSeconds -ge $processDeadline) { $bounded = $true; break }
                $event = $reader.ReadEvent()
                if ($null -eq $event) { break }
                try {
                    if ($eventCount -ge $MAX_PROCESS_EVENTS) { $bounded = $true; break }
                    $eventCount++
                    [xml]$eventXml = $event.ToXml()
                    $data = @{}
                    foreach ($entry in $eventXml.Event.EventData.Data) { $data[[string]$entry.Name] = [string]$entry.'#text' }
                    $parent = [string]$data[$source.Parent]
                    $child  = [string]$data[$source.Child]
                    if (-not $parent -or -not $child -or $parent -eq '-') { continue }
                    $usableCount++
                    if ([IO.Path]::GetFileName($parent) -ine 'w3wp.exe') { continue }
                    $name = [IO.Path]::GetFileName($child).ToLowerInvariant()
                    if ($suspiciousChildren -notcontains $name) { continue }
                    if (-not $matchesByChild.ContainsKey($name)) { $matchesByChild[$name] = @{ Hits = 0; Last = $null } }
                    $match = $matchesByChild[$name]
                    $match.Hits++
                    if ($event.TimeCreated -and ($null -eq $match.Last -or $event.TimeCreated -gt $match.Last)) { $match.Last = $event.TimeCreated }
                } finally { $event.Dispose() }
            }
            if ($usableCount -gt 0 -and -not $bounded) { $processCovered = $true }
            elseif ($bounded) { $processReasons += "$($source.Log): event or runtime limit reached" }
            else { $processReasons += "$($source.Log): no usable recent process creation events" }
        } catch {
            $processReasons += "$($source.Log): $($_.Exception.Message)"
        } finally {
            if ($reader) { $reader.Dispose() }
            foreach ($name in ($matchesByChild.Keys | Sort-Object)) {
                $match = $matchesByChild[$name]
                Add-SensorRow -Type 'Suspicious IIS Child Process' -Evidence "$($source.Log): w3wp.exe -> $name" -Hits ($match.Hits.ToString($culture)) -LastSeen (Get-IsoUtc $match.Last)
            }
        }
        if ($processCovered -or $timedOut -or $timer.Elapsed.TotalSeconds -ge $processDeadline) { break }
    }
    if (-not $processCovered) {
        Add-SensorRow -Type 'Scan Incomplete' -Evidence ('Process history coverage unavailable or bounded: ' + ($processReasons -join '; '))
    }

    ##*=============================================
    ##* End: IIS Process History Inspection
    ##*=============================================

    ##*=============================================
    ##* Begin: IIS Log Enumeration
    ##*=============================================

    # Enumerate each configured root, then sort the combined set so the newest logs are inspected first.
    # A root may contain another configured root; deduplicate by full path before scanning.

    $logFiles = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    $seen     = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($dir in $dirs) {
        if ($timer.Elapsed.TotalSeconds -ge $MAX_RUNTIME) { $timedOut = $true; break }

        try {
            if (-not (Test-Path -LiteralPath $dir -PathType Container -ErrorAction Stop)) {
                if ($dir -ne $httpErrDir) { Add-SensorRow -Type 'Scan Incomplete' -Evidence "IIS log directory unavailable: $dir" }
                continue
            }

            $enumErrors = @()
            Get-ChildItem -LiteralPath $dir -Filter '*.log' -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable enumErrors |
                Where-Object { $_.LastWriteTimeUtc -ge $cutoff } |
                ForEach-Object {
                    if ($seen.Add($_.FullName)) { $logFiles.Add($_) }
                }

            if ($enumErrors.Count -gt 0) {
                Add-SensorRow -Type 'Scan Incomplete' -Evidence "Partial log enumeration: $dir"
            }
        } catch {
            Add-SensorRow -Type 'Scan Incomplete' -Evidence "Log enumeration: $dir - $($_.Exception.Message)"
        }
    }

    $files = $logFiles | Sort-Object LastWriteTimeUtc -Descending
    if (-not ($logFiles | Where-Object { $_.Name -notlike 'httperr*.log' } | Select-Object -First 1)) {
        Add-SensorRow -Type 'Scan Incomplete' -Evidence 'No recent IIS site logs discovered.'
    }

    ##*=============================================
    ##* End: IIS Log Enumeration
    ##*=============================================

    ##*=============================================
    ##* Begin: IIS Log Inspection
    ##*=============================================

    # FileShare.ReadWrite allows inspection of active IIS logs; Delete allows log rotation.
    # Track field positions from each #Fields directive. Parse timestamps only on matching lines.

    $share = [System.IO.FileShare]'ReadWrite, Delete'

    foreach ($f in $files) {
        if ($timer.Elapsed.TotalSeconds -ge $MAX_RUNTIME) { $timedOut = $true; break }

        $fs        = $null
        $sr        = $null
        $xHits     = 0
        $rHits     = 0
        $uHits     = 0
        $uLast     = $null
        $uriIndex  = -1
        $queryIndex = -1
        $logType   = if ($f.Name -like 'httperr*.log') { 'HTTPERR' } else { 'IIS Log' }
        $uriAvailable = $false
        $xLast     = $null
        $rLast     = $null
        $lineCount = 0
        $dateIndex = -1
        $timeIndex = -1

        try {
            $fs = [System.IO.File]::Open($f.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
            $sr = [System.IO.StreamReader]::new($fs, [System.Text.Encoding]::UTF8, $true, 65536)

            while ($null -ne ($line = $sr.ReadLine())) {
                $lineCount++
                if (($lineCount % $CHECK_INTERVAL) -eq 0 -and $timer.Elapsed.TotalSeconds -ge $MAX_RUNTIME) {
                    $timedOut = $true
                    break
                }

                if (-not $line) { continue }

                if ($line.StartsWith('#Fields:', [StringComparison]::OrdinalIgnoreCase)) {
                    $fields    = $line.Substring(8).Trim().ToLowerInvariant() -split '\s+'
                    $dateIndex = [Array]::IndexOf($fields, 'date')
                    $timeIndex = [Array]::IndexOf($fields, 'time')
                    $uriIndex  = [Array]::IndexOf($fields, 'cs-uri-stem')
                    if ($uriIndex -lt 0) { $uriIndex = [Array]::IndexOf($fields, 'cs-uri') }
                    $queryIndex = [Array]::IndexOf($fields, 'cs-uri-query')
                    if ($uriIndex -ge 0) { $uriAvailable = $true }
                    continue
                }

                if ($line[0] -eq '#' -or $line.Length -lt 20) { continue }

                $isExploit   = $rxExploit.IsMatch($line)
                $isReadback  = $rxReadback.IsMatch($line)
                $isVariant = $false
                # Cheap prefilter avoids tokenizing ordinary requests.
                if ($uriIndex -ge 0 -and ($line.Contains('%') -or $line.Contains('..') -or $line.Contains('(X('))) {
                    $parts = $line -split '\s+'
                    if ($uriIndex -lt $parts.Count) {
                        $uri = $parts[$uriIndex]
                        if ($queryIndex -ge 0 -and $queryIndex -lt $parts.Count) { $uri += '?' + $parts[$queryIndex] }
                        $isVariant = ($rxQuote.IsMatch($uri) -and $rxSeparator.IsMatch($uri)) -or
                            ($rxTraversal.IsMatch($uri) -and ($rxWinSxS.IsMatch($uri) -or $rxCookieless.IsMatch($uri)))
                    }
                }
                if (-not ($isExploit -or $isReadback -or $isVariant)) { continue }

                $stamp = Get-IISLogTimestamp -Line $line -DateIndex $dateIndex -TimeIndex $timeIndex

                if ($isExploit) {
                    $xHits++
                    if ($stamp -is [datetime] -and ($null -eq $xLast -or $stamp -gt $xLast)) { $xLast = $stamp }
                }

                if ($isVariant) {
                    $uHits++
                    if ($stamp -is [datetime] -and ($null -eq $uLast -or $stamp -gt $uLast)) { $uLast = $stamp }
                }

                if ($isReadback) {
                    $rHits++
                    if ($stamp -is [datetime] -and ($null -eq $rLast -or $stamp -gt $rLast)) { $rLast = $stamp }
                }
            }
        } catch {
            Add-SensorRow -Type 'Scan Incomplete' -Evidence "Log inspection: $($f.FullName) - $($_.Exception.Message)"
        } finally {
            if ($sr) { $sr.Dispose() }
            if ($fs) { $fs.Dispose() }
        }

        if ($xHits) {
            Add-SensorRow -Type "$logType Exploit Request" -Evidence $f.FullName -Hits ($xHits.ToString($culture)) -LastSeen (Get-IsoUtc $xLast)
        }

        if ($rHits) {
            Add-SensorRow -Type "$logType Output Read-Back" -Evidence $f.FullName -Hits ($rHits.ToString($culture)) -LastSeen (Get-IsoUtc $rLast)
        }

        if ($uHits) {
            Add-SensorRow -Type "$logType Suspicious Request" -Evidence $f.FullName -Hits ($uHits.ToString($culture)) -LastSeen (Get-IsoUtc $uLast)
        }
        if (-not $uriAvailable -and $lineCount -gt 0) {
            Add-SensorRow -Type 'Scan Incomplete' -Evidence "URI fields unavailable: $($f.FullName)"
        }

        if ($timedOut) { break }
    }

    ##*=============================================
    ##* End: IIS Log Inspection
    ##*=============================================

    ##*=============================================
    ##* Begin: Collection Output
    ##*=============================================

    # Preserve partial findings if the runtime budget was exhausted. Never emit a clean sentinel after a known collection failure.

    if ($timedOut -or $timer.Elapsed.TotalSeconds -ge $MAX_RUNTIME) {
        Add-SensorRow -Type 'Scan Incomplete' -Evidence "Runtime budget of $MAX_RUNTIME seconds reached. Reduce LookbackDays or increase ScanTimeoutSeconds."
    }

    $timer.Stop()

    if ($rows.Count -eq 0) {
        $row = @($NONE, $NONE, $NONE, $NONE)
        Write-Output ($row -join $D)
    } else {
        foreach ($row in $rows) { Write-Output $row }
    }

    ##*=============================================
    ##* End: Collection Output
    ##*=============================================

}
# End Region : Get-NemesIISIndicators

##*=============================================
##* End: Function Declarations
##*=============================================

##*=============================================
##* Begin: Package Execution
##*=============================================

try {
    # Prevent overlapping actions from invalidating each other's conclusion artifacts.
    $mutex = [System.Threading.Mutex]::new($false, $MUTEX_NAME)
    try {
        $ownsMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }

    if (-not $ownsMutex) {
        $exitCode = 3
        throw 'A NemesIIS scan is already running.'
    }

    $dir = [IO.Directory]::CreateDirectory($ARTIFACT_ROOT)
    $ancestor = $dir
    while ($ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Artifact path contains a reparse point' }
        $ancestor = $ancestor.Parent
    }
    $summaryDir = [IO.Directory]::CreateDirectory($SUMMARY_ROOT)
    if ($summaryDir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Summary path contains a reparse point' }

    # Delete only the known conclusion files; leave unrelated artifacts untouched.
    foreach ($name in $ARTIFACT_NAMES) {
        [System.IO.File]::Delete((Join-Path $ARTIFACT_ROOT ('nemesiis-{0}.txt' -f $name)))
    }
    Remove-SummaryArtifacts -States $ARTIFACT_NAMES
    $invalidated = $true

    # Deserialize Core parameters before numeric validation or artifact metadata.
    $days = Convert-CoreNumericParameter -Value $LookbackDays -Name 'LookbackDays' -Minimum 1 -Maximum 365
    $effectiveDays = $days
    $runtime = Convert-CoreNumericParameter -Value $ScanTimeoutSeconds -Name 'ScanTimeoutSeconds' -Minimum 15 -Maximum 3600
    $effectiveRuntime = $runtime

    Write-ConclusionArtifact -Conclusion 'in-progress'

    $rows = @(Get-NemesIISIndicators -LookbackDays $days -RuntimeSeconds $runtime)
    if ($rows.Count -eq 0) { throw 'Collector returned no rows.' }

    $hasFindings   = $false
    $hasIncomplete = $false
    $hasNone       = $false

    foreach ($row in $rows) {
        $columns = $row -split $D, 4
        if ($columns.Count -ne 4) { throw 'Collector returned an invalid row.' }

        switch ($columns[0]) {
            'None' {
                if ($row -ne 'None~None~None~None') { throw 'Invalid clean sentinel.' }
                $hasNone = $true
            }
            'Scan Incomplete' { $hasIncomplete = $true }
            'Invalid Parameter' { throw $columns[1] }
            'Command Output File' { $hasFindings = $true }
            'GodPotato Drop' { $hasFindings = $true }
            'IIS Log Exploit Request' { $hasFindings = $true }
            'IIS Log Output Read-Back' { $hasFindings = $true }
            'IIS Log Suspicious Request' { $hasFindings = $true }
            'HTTPERR Exploit Request' { $hasFindings = $true }
            'HTTPERR Output Read-Back' { $hasFindings = $true }
            'HTTPERR Suspicious Request' { $hasFindings = $true }
            'Suspicious IIS Child Process' { $hasFindings = $true }
            default { throw "Unexpected collector result type: $($columns[0])" }
        }
    }

    if ($hasNone -and $rows.Count -ne 1) { throw 'Clean sentinel returned alongside other results.' }

    if ($hasFindings -and $hasIncomplete) {
        $conclusion = 'indicators-found-incomplete'
        $exitCode   = 2
    } elseif ($hasFindings) {
        $conclusion = 'indicators-found'
        $exitCode   = 0
    } elseif ($hasIncomplete) {
        $conclusion = 'incomplete'
        $exitCode   = 2
    } elseif ($hasNone) {
        $conclusion = 'no-indicators'
        $exitCode   = 0
    } else {
        throw 'Collector returned no recognized conclusion.'
    }

    Write-ConclusionArtifact -Conclusion $conclusion -Rows $rows
    $published = $true
    Remove-SummaryArtifacts -States @('in-progress')
    [System.IO.File]::Delete((Join-Path $ARTIFACT_ROOT 'nemesiis-in-progress.txt'))

    Write-Output "NemesIIS conclusion: $conclusion"
} catch {
    $message = ($_.Exception.Message -replace '[~\r\n\t]+', ' ' -replace '[^\x20-\x7E]', '?').Trim()
    if ($exitCode -ne 3) { $exitCode = 1 }

    # Never overwrite another run or publish a competing conclusion after publication.
    if ($ownsMutex -and $invalidated -and -not $published) {
        try {
            $errorRow = @('Package Error', $message, $NONE, $NONE) -join $D
            Write-ConclusionArtifact -Conclusion 'error' -Rows (@($rows) + @($errorRow))
            Remove-SummaryArtifacts -States @('in-progress')
            [System.IO.File]::Delete((Join-Path $ARTIFACT_ROOT 'nemesiis-in-progress.txt'))
        } catch {
            Write-Output "Unable to publish error artifact: $($_.Exception.Message)"
        }
    }

    Write-Output "NemesIIS package error: $message"
} finally {
    if ($ownsMutex -and $mutex) { $mutex.ReleaseMutex() }
    if ($mutex) { $mutex.Dispose() }
}

exit $exitCode

##*=============================================
##* End: Package Execution
##*=============================================
