<#
.SYNOPSIS
	Invoke-NemesIISExposure publishes NemesIIS Exposure conclusion artifacts.
	# LICENSE #
	Copyright (C) 2026 - Brent Henderson - Build Break Automate LLC. - https://buildbreakautomate.com
	Need help with implementation? Contact me at https://buildbreakautomate.com/index.php/need-help/ for implementation / consulting services.
	Always happy to meet new people; add me on LinkedIn at https://www.linkedin.com/in/brentmhenderson/.
	This program is free software: you can redistribute it and/or modify it under the terms of the GNU Lesser General Public License as published 
	by the Free Software Foundation, either version 3 of the License, or any later version. This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
	You should have received a copy of the GNU Lesser General Public License along with this program. If not, see <http://www.gnu.org/licenses/>.
.DESCRIPTION
	Inventory IIS and compare standard System.Web.dll product versions to mapped fixed-build floors.
.PARAMETER ScanTimeoutSeconds
	URL-encoded or plain cooperative runtime (default 240; 15-3600).
.OUTPUTS
    Fixed evidence artifact plus a UTC-stamped summary under artifacts\summaries.
	Conclusion artifact with metadata and Type~Evidence~Value~LastSeen rows.
	Unknown values use None. LastSeen is UTC. Scan Incomplete is not a clean result.
.NOTES
	Version  : 1.0.2
	Host     : Windows PowerShell 5.1, SYSTEM (native or WOW64)
	Encoding : ASCII, no BOM
	Value is a version, state, or inventory value. Patch floors do not prove loaded assembly state or effective reachability.
	Cooperative time budget; blocking filesystem calls can exceed it. Local reads only.
#>

#Requires -Version 5.1

param(
    [string]$ScanTimeoutSeconds = '240'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Invoke-Collection {
    param([string]$RawDays,[string]$RawRuntime)
##*=============================================
##* Begin: Variable Initialization
##*=============================================

    ## Variables: Preference settings
    $ErrorActionPreference = 'Stop'
    $ProgressPreference    = 'SilentlyContinue'

    ## Variables: Collection constants
    $D            = '~'
    $NONE         = 'None'
    $MAX_ROWS     = 250
    $MAX_FILES    = 100000
    $MAX_DIRS     = 20000
    $MAX_CONFIG_BYTES = 8388608
    $rows         = New-Object 'System.Collections.Generic.List[string]'
    $timer        = [System.Diagnostics.Stopwatch]::StartNew()
    $incomplete   = $false
    $budget       = $false
    $culture      = [System.Globalization.CultureInfo]::InvariantCulture
    $system32     = Join-Path $env:windir 'System32'
    $sysnative    = Join-Path $env:windir 'Sysnative'
    $isWOW64      = [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
    $nativeDir    = if ($isWOW64) { $sysnative } else { $system32 }
    $configPath   = Join-Path $nativeDir 'inetsrv\config\applicationHost.config'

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
            Formats a timestamp as ISO 8601 UTC.
        .Description
            Formats a timestamp as ISO 8601 UTC.
        .Example
            PS C:\> Get-IsoUtc (Get-Date)
        #>
        param($Value)
        if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss'Z'", $culture) }
        return $NONE
    }
    # End Region : Get-IsoUtc

    # Begin Region : Add-SensorRow
    function Add-SensorRow {
        <#
        .Synopsis
            Adds a sanitized four-column row; never emits incidental output.
        .Description
            Adds a sanitized four-column row; never emits incidental output.
        .Example
            PS C:\> Add-SensorRow -Type "Review" -Evidence "Example"
        #>
        param([string]$Type, [string]$Evidence = $NONE, [string]$Value = $NONE, [string]$LastSeen = $NONE)
        if ($rows.Count -ge $MAX_ROWS) {
            if ($rows.Count -eq $MAX_ROWS) { $rows.Add('Scan Incomplete~Result limit reached~None~None') }
            return
        }
        $fields = foreach ($field in @($Type,$Evidence,$Value,$LastSeen)) {
            if ([string]::IsNullOrWhiteSpace($field)) { $NONE }
            else {
                $clean = $field -replace '[^\x20-\x7E]|~','?'
                if ($clean.Length -gt 700) { $clean.Substring(0,700) } else { $clean }
            }
        }
        $rows.Add(($fields -join $D))
    }
    # End Region : Add-SensorRow

    # Begin Region : Resolve-NativePath
    function Resolve-NativePath {
        <#
        .Synopsis
            Expands local paths and resolves native System32 under WOW64.
        .Description
            Expands local paths and resolves native System32 under WOW64.
        .Example
            PS C:\> Resolve-NativePath "%windir%\System32"
        #>
        param([string]$Path)
        $p = [Environment]::ExpandEnvironmentVariables($Path)
        if ($isWOW64 -and ($p.Equals($system32,[StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($system32 + '\',[StringComparison]::OrdinalIgnoreCase))) {
            $p = $sysnative + $p.Substring($system32.Length)
        }
        return $p
    }
    # End Region : Resolve-NativePath

    # Begin Region : Read-LocalXml
    function Read-LocalXml {
        <#
        .Synopsis
            Reads bounded XML without DTDs or external resource resolution.
        .Description
            Reads bounded XML without DTDs or external resource resolution.
        .Example
            PS C:\> Read-LocalXml $configPath
        #>
        param([string]$Path)
        $reader = $null
        try {
            $file = Get-Item -LiteralPath $Path -ErrorAction Stop
            if ($file.Length -gt $MAX_CONFIG_BYTES) { throw 'Configuration size limit' }
            $settings = New-Object System.Xml.XmlReaderSettings
            $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
            $settings.XmlResolver = $null
            $settings.MaxCharactersInDocument = $MAX_CONFIG_BYTES
            $doc = New-Object System.Xml.XmlDocument
            $doc.XmlResolver = $null
            $reader = [System.Xml.XmlReader]::Create($Path,$settings)
            $doc.Load($reader)
            return ,$doc
        } finally { if ($reader) { $reader.Dispose() } }
    }
    # End Region : Read-LocalXml

    # Begin Region : Get-IISConfiguration
    function Get-IISConfiguration {
        <#
        .Synopsis
            Discovers local IIS configuration and flags shared configuration.
        .Description
            Discovers local IIS configuration and flags shared configuration.
        .Example
            PS C:\> Get-IISConfiguration
        #>
        $redirect = Join-Path $nativeDir 'inetsrv\config\redirection.config'
        if (Test-Path -LiteralPath $redirect -PathType Leaf) {
            try {
                $xml = Read-LocalXml $redirect
                $node = $xml.SelectSingleNode('/configuration/configurationRedirection')
                if ($node -and $node.GetAttribute('enabled') -eq 'true') {
                    Add-SensorRow 'Scan Incomplete' 'Shared IIS configuration is enabled; local configuration not authoritative'
                    return
                }
            } catch { Add-SensorRow 'Scan Incomplete' 'Cannot inspect IIS configuration redirection'; return }
        }
        if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
            if (Get-Service -Name W3SVC -ErrorAction SilentlyContinue) { Add-SensorRow 'Scan Incomplete' 'IIS service exists but applicationHost.config is missing' }
            else { Add-SensorRow 'Not Applicable' 'Local IIS configuration not found' }
            return
        }
        try { return ,(Read-LocalXml $configPath) }
        catch { Add-SensorRow 'Scan Incomplete' 'Cannot parse applicationHost.config' }
    }
    # End Region : Get-IISConfiguration

    # Begin Region : Get-OSDetails
    function Get-OSDetails {
        <#
        .Synopsis
            Reads native Windows build, UBR and server/client identity.
        .Description
            Reads native Windows build, UBR and server/client identity.
        .Example
            PS C:\> Get-OSDetails
        #>
        $base = $null; $key = $null
        try {
            $view = if ([Environment]::Is64BitOperatingSystem) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Registry32 }
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$view)
            $key = $base.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion')
            if (-not $key) { throw 'Missing OS registry key' }
            $build = $key.GetValue('CurrentBuildNumber'); $ubr = $key.GetValue('UBR')
            $installation = $key.GetValue('InstallationType')
            if ($null -eq $build -or $null -eq $ubr -or -not $installation) { throw 'Missing OS build details' }
            [pscustomobject]@{ Build=[int]$build; UBR=[int]$ubr; Server=($installation -like 'Server*') }
        } finally { if ($key) { $key.Dispose() }; if ($base) { $base.Dispose() } }
    }
    # End Region : Get-OSDetails

    # Begin Region : Get-RestartEvidence
    function Get-RestartEvidence {
        <#
        .Synopsis
            Reports pending servicing indicators without asserting loaded binary state.
        .Description
            Reports pending servicing indicators without asserting loaded binary state.
        .Example
            PS C:\> Get-RestartEvidence
        #>
        $pending = $false
        foreach ($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {
            if (Test-Path -LiteralPath $p) { $pending = $true }
        }
        # Query both native registry views through native registry API for CBS/WU below when WOW64.
        if ($isWOW64) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
            try {
                foreach ($p in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {
                    $k = $base.OpenSubKey($p); if ($k) { $pending = $true; $k.Dispose() }
                }
            } finally { $base.Dispose() }
        }
        if ($pending) { Add-SensorRow 'Review' 'Pending servicing restart indicator' 'True' }
        else { Add-SensorRow 'Inventory' 'CBS/WU restart markers not found; loaded binary state not verified' 'None' }
    }
    # End Region : Get-RestartEvidence

    # Begin Region : Invoke-Inspection
    function Invoke-Inspection {
        <#
        .Synopsis
            Executes the collector within the current result scope.
        .Description
            Executes the collector within the current result scope.
        .Example
            PS C:\> Invoke-Inspection
        #>
        $config = Get-IISConfiguration
        if (-not $config) { return }
        $os = Get-OSDetails
        Add-SensorRow 'Inventory' 'Windows build and UBR' ("{0}.{1}" -f $os.Build,$os.UBR)
        $service = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
        if ($service) { Add-SensorRow 'Inventory' 'W3SVC' ([string]$service.Status) }
        else { Add-SensorRow 'Scan Incomplete' 'W3SVC service unavailable' }
        $poolNodes = $config.SelectNodes('/configuration/system.applicationHost/applicationPools/add')
        $poolDefaults = $config.SelectSingleNode('/configuration/system.applicationHost/applicationPools/applicationPoolDefaults')
        foreach ($pool in $poolNodes) {
            $runtimeVersion = $pool.GetAttribute('managedRuntimeVersion')
            if (-not $pool.HasAttribute('managedRuntimeVersion')) {
                $runtimeVersion = if ($poolDefaults -and $poolDefaults.HasAttribute('managedRuntimeVersion')) { $poolDefaults.GetAttribute('managedRuntimeVersion') } else { 'v4.0 (schema default)' }
            }
            if (-not $runtimeVersion) { $runtimeVersion = 'No Managed Code' }
            Add-SensorRow 'Inventory' ('Application pool: ' + $pool.GetAttribute('name')) $runtimeVersion
        }
        # Native optional-feature inventory from the IIS setup component registry.
        $components = $null; $base = $null
        try {
            $view = if ([Environment]::Is64BitOperatingSystem) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Registry32 }
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$view)
            $components = $base.OpenSubKey('SOFTWARE\Microsoft\InetStp\Components')
            if ($components) {
                foreach ($name in @('ASPNET','ASPNET45','NetFxExtensibility','NetFxExtensibility45')) {
                    $value = $components.GetValue($name)
                    if ($null -ne $value) { Add-SensorRow 'Inventory' ('IIS setup component: ' + $name) ([string]$value) }
                    else { Add-SensorRow 'Inventory' ('IIS setup component: ' + $name) 'Not recorded' }
                }
            } else { Add-SensorRow 'Scan Incomplete' 'IIS setup component registry unavailable' }
        } finally { if ($components) { $components.Dispose() }; if ($base) { $base.Dispose() } }
        # Per-OS branch floors from published 8 Dec 2026 fixed System.Web versions.
        # Unsupported or unmapped versions are not assumed to be safe.
        $floorV2 = @{14393=8990;17763=9077;19044=9192;19045=9192;20348=9192;26100=9192;26200=9192;26300=9192;28000=9192}
        $allowed48 = @(14393,17763,19044,19045,20348)
        $allowed481 = @(19044,19045,20348,26100,26200,26300,28000)
        $allowed47 = @(14393,17763)
        $frameworkDirs = @('Framework')
        if ([Environment]::Is64BitOperatingSystem) { $frameworkDirs += 'Framework64' }
        $dllCount = 0
        foreach ($arch in $frameworkDirs) {
            foreach ($branch in @('v2.0.50727','v4.0.30319')) {
                $path = Join-Path $env:windir "Microsoft.NET\$arch\$branch\System.Web.dll"
                if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
                $dllCount++
                try {
                    $file = Get-Item -LiteralPath $path -ErrorAction Stop
                    $vi = $file.VersionInfo
                    $m = [regex]::Match([string]$vi.ProductVersion,'^\s*(\d+\.\d+\.\d+\.\d+)')
                    if (-not $m.Success) { Add-SensorRow 'Scan Incomplete' "Unrecognized product version: $path"; continue }
                    $v = [version]$m.Groups[1].Value; $floor = $null
                    if ($branch -eq 'v2.0.50727' -and $v.Major -eq 2 -and $v.Minor -eq 0 -and $v.Build -eq 50727 -and $floorV2.ContainsKey($os.Build)) {
                        $floor = [version]('2.0.50727.' + $floorV2[$os.Build])
                    } elseif ($branch -eq 'v4.0.30319' -and $v.Major -eq 4) {
                        if ($v.Minor -eq 7 -and $allowed47 -contains $os.Build -and $v.Build -ge 2000 -and $v.Build -lt 5000) { $floor = [version]'4.7.4152.0' }
                        elseif ($v.Minor -eq 8 -and $allowed48 -contains $os.Build -and $v.Build -ge 3000 -and $v.Build -lt 6000) { $floor = [version]'4.8.4813.0' }
                        elseif ($v.Minor -eq 8 -and $allowed481 -contains $os.Build -and $v.Build -ge 8000 -and $v.Build -lt 11000) {
                            $floor = if ($os.Build -eq 26300) { [version]'4.8.10011.0' } else { [version]'4.8.9366.0' }
                        }
                    }
                    if (-not $floor) { Add-SensorRow 'Scan Incomplete' "$path; product $v; no mapped floor"; continue }
                    $type = if ($v -lt $floor) { 'Below Fixed Build' } else { 'At Or Above Fixed Build' }
                    Add-SensorRow $type "$path; minimum $floor" ([string]$v) (Get-IsoUtc $file.LastWriteTimeUtc)
                } catch { Add-SensorRow 'Scan Incomplete' "Cannot inspect version: $path" }
            }
        }
        if ($dllCount -eq 0) { Add-SensorRow 'Scan Incomplete' 'No System.Web.dll found in standard framework paths' }
        Get-RestartEvidence
    }
    # End Region : Invoke-Inspection

##*=============================================
##* End: Function Declarations
##*=============================================

##*=============================================
##* Begin: Collection
##*=============================================

    $days = 14; $runtime = 45; $valid = $true
    try {
        $inputDays = [Uri]::UnescapeDataString([string]$RawDays).Trim()
        if ($inputDays -and $inputDays -notmatch '^\|\|LookbackDays\|\|$') {
            if (-not [int]::TryParse($inputDays,[ref]$days) -or $days -lt 1 -or $days -gt 365) { throw 'Invalid lookback' }
        }
        if (-not [int]::TryParse([string]$RawRuntime,[ref]$runtime) -or $runtime -lt 15 -or $runtime -gt 3600) { throw 'Invalid runtime' }
    } catch { Add-SensorRow 'Invalid Parameter' 'LookbackDays 1-365; ScanTimeoutSeconds 15-3600'; $valid = $false }
    if ($valid) {
        try { Invoke-Inspection }
        catch { Add-SensorRow 'Scan Incomplete' 'Unexpected collection failure; inspect locally' }
        if ($timer.Elapsed.TotalSeconds -ge $runtime) { Add-SensorRow 'Scan Incomplete' 'Cooperative runtime budget reached' }
    }

##*=============================================
##* End: Collection
##*=============================================

##*=============================================
##* Begin: Sensor Output
##*=============================================

    if ($rows.Count -eq 0) { Add-SensorRow 'None' }
    Write-Output ($rows.ToArray())

##*=============================================
##* End: Sensor Output
##*=============================================
}

##*=============================================
##* Begin: Package Execution
##*=============================================

$ARTIFACT_ROOT = 'C:\ProgramData\brk\artifacts'
$SUMMARY_ROOT  = Join-Path $ARTIFACT_ROOT 'summaries'
$PREFIX        = 'nemesiis-exposure'
$MUTEX_NAME    = 'Global\brk-' + $PREFIX
$STATES        = @('below-fixed-build','below-fixed-build-incomplete','fixed-build-observed','review','incomplete','not-applicable','error','in-progress')
$started       = [datetime]::UtcNow
$runId         = [guid]::NewGuid().ToString('N')
$mutex         = $null
$owned         = $false
$invalidated   = $false
$exitCode      = 1
$effectiveDays    = 'None'
$effectiveRuntime = 'None'
$parameterError   = $null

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
        Publishes the conclusion using a same-directory atomic rename.
    .Description
        Writes ASCII metadata and rows without collecting any secrets.
    .Example
        PS C:\> Write-ConclusionArtifact 'in-progress' @()
    #>
    param([string]$Conclusion,[string[]]$ResultRows)
    $dest = Join-Path $ARTIFACT_ROOT ($PREFIX + '-' + $Conclusion + '.txt')
    $publishedUtc = [datetime]::UtcNow
    $lines = @(
        "Conclusion=$Conclusion"
        "ComputerName=$env:COMPUTERNAME"
        'PackageVersion=1.0.2'
        "RunId=$runId"
        ('StartedUTC=' + $started.ToString('o'))
        ('WrittenUTC=' + $publishedUtc.ToString('o'))
        "LookbackDays=$effectiveDays"
        "ScanTimeoutSeconds=$effectiveRuntime"
        ''
        'Type~Evidence~Value~LastSeen'
    ) + @($ResultRows)
    Publish-ArtifactPair -Path $dest -Lines $lines -Conclusion $Conclusion -Rows $ResultRows -Timestamp $publishedUtc
}
# End Region : Write-ConclusionArtifact

try {
    $mutex = New-Object System.Threading.Mutex($false,$MUTEX_NAME)
    try { $owned = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
    if (-not $owned) { exit 3 }
    # Do not publish into a reparse point or an untrusted artifact directory.
    $dir = [IO.Directory]::CreateDirectory($ARTIFACT_ROOT)
    $ancestor = $dir
    while ($ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Artifact path contains a reparse point' }
        $ancestor = $ancestor.Parent
    }
    $summaryDir = [IO.Directory]::CreateDirectory($SUMMARY_ROOT)
    if ($summaryDir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Summary path contains a reparse point' }
    # Parent ACLs must be provisioned by the administrator; see README.
    foreach ($state in $STATES) {
        $p = Join-Path $ARTIFACT_ROOT ($PREFIX + '-' + $state + '.txt')
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction Stop }
    }
    Remove-SummaryArtifacts -States $STATES
    $invalidated = $true
    # Deserialize Core parameters once at the package boundary.
    try {
        # Inventory collectors have no lookback input; retain internal collector default.
        $days = 14
        $effectiveDays = 'Not Applicable'
        $runtime = Convert-CoreNumericParameter -Value $ScanTimeoutSeconds -Name 'ScanTimeoutSeconds' -Minimum 15 -Maximum 3600
        $effectiveRuntime = $runtime
    } catch {
        $parameterError = $_.Exception.Message
        throw
    }
    Write-ConclusionArtifact 'in-progress' @()
    $result = @(Invoke-Collection -RawDays $days -RawRuntime $runtime)
    if ($result.Count -eq 0) { throw 'Collector returned no rows' }
    $types = @($result | ForEach-Object { ($_ -split '~',2)[0] })
    $partial = ($types -contains 'Scan Incomplete' -or $types -contains 'Invalid Parameter')
    $badParam = $types -contains 'Invalid Parameter'
    $notApplicable = $types -contains 'Not Applicable'
    $finding = $false
    $conclusion = 'no-indicators'
    if ($types -contains 'Below Fixed Build') { $conclusion = if ($partial) { 'below-fixed-build-incomplete' } else { 'below-fixed-build' } }
    elseif ($partial) { $conclusion = 'incomplete' }
    elseif ($notApplicable) { $conclusion = 'not-applicable' }
    elseif ($types -contains 'Review') { $conclusion = 'review' }
    elseif ($types -contains 'At Or Above Fixed Build') { $conclusion = 'fixed-build-observed' }
    else { $conclusion = 'incomplete'; $partial = $true }
    if ($badParam) { $conclusion = 'error'; $exitCode = 1 }
    elseif ($partial) { $exitCode = 2 }
    else { $exitCode = 0 }
    Write-ConclusionArtifact $conclusion $result
    Remove-SummaryArtifacts -States @('in-progress')
    Remove-Item -LiteralPath (Join-Path $ARTIFACT_ROOT ($PREFIX + '-in-progress.txt')) -Force -ErrorAction Stop
    Write-Output "Conclusion=$conclusion"
} catch {
    $exitCode = 1
    if ($owned -and $invalidated) {
        try {
            # Keep any already-published terminal result rather than creating a second terminal state.
            $terminal = @($STATES | Where-Object { $_ -ne 'in-progress' -and (Test-Path -LiteralPath (Join-Path $ARTIFACT_ROOT ($PREFIX + '-' + $_ + '.txt'))) })
            if ($terminal.Count -eq 0) {
                $errorRow = if ($parameterError) {
                    'Invalid Parameter~' + ($parameterError -replace '[~\r\n\t]+', ' ' -replace '[^\x20-\x7E]', '?') + '~None~None'
                } else { 'Scan Incomplete~Package execution failed~None~None' }
                Write-ConclusionArtifact 'error' @($errorRow)
            }
            Remove-SummaryArtifacts -States @('in-progress')
            $progress = Join-Path $ARTIFACT_ROOT ($PREFIX + '-in-progress.txt')
            if (Test-Path -LiteralPath $progress) { Remove-Item -LiteralPath $progress -Force -ErrorAction Stop }
        } catch { Write-Output 'Artifact publication failed; inspect action status' }
    }
    Write-Output 'Package execution failed; inspect action status and artifact directory'
} finally {
    if ($mutex) { if ($owned) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
}
exit $exitCode

##*=============================================
##* End: Package Execution
##*=============================================
