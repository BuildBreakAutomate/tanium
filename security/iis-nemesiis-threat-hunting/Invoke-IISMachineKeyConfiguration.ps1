<#
.SYNOPSIS
	Invoke-IISMachineKeyConfiguration publishes IIS Machine Key Configuration conclusion artifacts.
	# LICENSE #
	Copyright (C) 2026 - Brent Henderson - Build Break Automate LLC. - https://buildbreakautomate.com
	Need help with implementation? Contact me at https://buildbreakautomate.com/index.php/need-help/ for implementation / consulting services.
	Always happy to meet new people; add me on LinkedIn at https://www.linkedin.com/in/brentmhenderson/.
	This program is free software: you can redistribute it and/or modify it under the terms of the GNU Lesser General Public License as published 
	by the Free Software Foundation, either version 3 of the License, or any later version. This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
	You should have received a copy of the GNU Lesser General Public License along with this program. If not, see <http://www.gnu.org/licenses/>.
.DESCRIPTION
	Inventory explicit and auto-generated ASP.NET machineKey declarations in local IIS and framework configuration.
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
	Value contains attribute names only, never key material. Effective inheritance, custom providers and external configuration are not resolved.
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

    # Begin Region : Get-IISRoots
    function Get-IISRoots {
        <#
        .Synopsis
            Returns configured local site and virtual directory physical roots.
        .Description
            Returns configured local site and virtual directory physical roots.
        .Example
            PS C:\> Get-IISRoots $config
        #>
        param([xml]$Config)
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $nodes = $Config.SelectNodes('/configuration/system.applicationHost/sites/site/application/virtualDirectory')
        if ($nodes.Count -eq 0) { Add-SensorRow 'Scan Incomplete' 'No configured virtual directories found' }
        foreach ($node in $nodes) {
            $raw = $node.GetAttribute('physicalPath')
            if ([string]::IsNullOrWhiteSpace($raw)) { Add-SensorRow 'Scan Incomplete' 'Empty IIS physical root omitted'; continue }
            $p = Resolve-NativePath $raw
            if ($p -notmatch '^[A-Za-z]:\\' -or $p -match '%[^%]+%') {
                Add-SensorRow 'Scan Incomplete' 'Non-local or unresolved IIS physical root omitted'; continue
            }
            try { $p = [IO.Path]::GetFullPath($p) } catch { Add-SensorRow 'Scan Incomplete' 'Invalid IIS physical root'; continue }
            if ($seen.Add($p)) { $p }
        }
    }
    # End Region : Get-IISRoots

    # Begin Region : Get-BoundedFiles
    function Get-BoundedFiles {
        <#
        .Synopsis
            Walks local roots without following reparse points, with time and size bounds.
        .Description
            Walks local roots without following reparse points, with time and size bounds.
        .Example
            PS C:\> Get-BoundedFiles -Roots @("C:\inetpub") -Extensions @(".aspx")
        #>
        param([string[]]$Roots,[string[]]$Extensions,[string]$Name = '')
        $visited = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $pending = New-Object 'System.Collections.Generic.Stack[string]'
        foreach ($root in $Roots) { $pending.Push($root) }
        $dirs = 0; $files = 0
        while ($pending.Count -gt 0) {
            if ($timer.Elapsed.TotalSeconds -ge $runtime -or $dirs -ge $MAX_DIRS) { Add-SensorRow 'Scan Incomplete' 'Directory or runtime limit reached'; return }
            $path = $pending.Pop()
            if (-not $visited.Add($path)) { continue }
            $dirs++
            try {
                $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
                $drive = New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($path))
                if ($drive.DriveType -ne [IO.DriveType]::Fixed) { Add-SensorRow 'Scan Incomplete' "Non-fixed drive omitted: $path"; continue }
                $ancestor = $item
                $reparse = $false
                while ($ancestor) {
                    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { $reparse = $true; break }
                    $ancestor = $ancestor.Parent
                }
                if ($reparse) { Add-SensorRow 'Scan Incomplete' "Reparse ancestor omitted: $path"; continue }
                if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    Add-SensorRow 'Scan Incomplete' "Non-directory or reparse root omitted: $path"; continue
                }
                foreach ($child in $item.EnumerateFileSystemInfos()) {
                    if ($timer.Elapsed.TotalSeconds -ge $runtime) { Add-SensorRow 'Scan Incomplete' 'Runtime limit reached'; return }
                    if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) { Add-SensorRow 'Scan Incomplete' "Reparse point omitted: $($child.FullName)"; continue }
                    if ($child.Attributes -band [IO.FileAttributes]::Directory) { $pending.Push($child.FullName); continue }
                    $files++
                    if ($files -gt $MAX_FILES) { Add-SensorRow 'Scan Incomplete' 'File enumeration limit reached'; return }
                    if ($Name) { if ($child.Name -ieq $Name) { $child } }
                    elseif ($Extensions -contains $child.Extension) { $child }
                }
            } catch { Add-SensorRow 'Scan Incomplete' "Directory unavailable: $path" }
        }
    }
    # End Region : Get-BoundedFiles

    # Begin Region : Inspect-MachineKeyConfiguration
    function Inspect-MachineKeyConfiguration {
        <#
        .Synopsis
            Classifies declarations without returning any key material or XML content.
        .Description
            Classifies declarations without returning any key material or XML content.
        .Example
            PS C:\> Inspect-MachineKeyConfiguration "C:\inetpub\wwwroot\web.config"
        #>
        param([string]$Path)
        try {
            $doc = Read-LocalXml $Path
            $file = Get-Item -LiteralPath $Path -ErrorAction Stop
            if ($doc.SelectNodes('//system.web[@configSource or @configProtectionProvider or EncryptedData]').Count -gt 0) {
                Add-SensorRow 'Scan Incomplete' "$Path; external or protected system.web section"; return
            }
            $nodes = $doc.SelectNodes('//system.web/machineKey')
            foreach ($node in $nodes) {
                if ($node.HasAttribute('configSource') -or $node.HasAttribute('configProtectionProvider') -or $node.SelectSingleNode('EncryptedData')) {
                    Add-SensorRow 'Scan Incomplete' "$Path; external or protected machineKey section"; continue
                }
                $explicit = @(); $auto = @()
                foreach ($name in @('validationKey','decryptionKey')) {
                    if ($node.HasAttribute($name)) {
                        $value = $node.GetAttribute($name)
                        if ($value -match '^AutoGenerate(?:,|$)') { $auto += $name }
                        elseif (-not [string]::IsNullOrWhiteSpace($value)) { $explicit += $name }
                    }
                }
                if ($explicit.Count -gt 0) { Add-SensorRow 'Explicit Machine Key' $Path ($explicit -join ',') (Get-IsoUtc $file.LastWriteTimeUtc) }
                elseif ($auto.Count -gt 0) { Add-SensorRow 'AutoGenerate Declaration' $Path ($auto -join ',') (Get-IsoUtc $file.LastWriteTimeUtc) }
                else { Add-SensorRow 'Inventory' "$Path; machineKey declaration without explicit key attributes" }
                $value = $null
            }
        } catch { Add-SensorRow 'Scan Incomplete' "Cannot inspect configuration: $Path" }
    }
    # End Region : Inspect-MachineKeyConfiguration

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
        $roots = @(Get-IISRoots $config)
        $seenConfigs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $frameworkDirs = @('Framework')
        if ([Environment]::Is64BitOperatingSystem) { $frameworkDirs += 'Framework64' }
        foreach ($arch in $frameworkDirs) {
            foreach ($branch in @('v2.0.50727','v4.0.30319')) {
                foreach ($name in @('machine.config','web.config')) {
                    $path = Join-Path $env:windir "Microsoft.NET\$arch\$branch\CONFIG\$name"
                    if ((Test-Path -LiteralPath $path -PathType Leaf) -and $seenConfigs.Add($path)) { Inspect-MachineKeyConfiguration $path }
                }
            }
        }
        # Also inspect location-specific declarations in applicationHost.config.
        Inspect-MachineKeyConfiguration $configPath
        Get-BoundedFiles -Roots $roots -Name 'web.config' | ForEach-Object {
            if ($seenConfigs.Add($_.FullName)) { Inspect-MachineKeyConfiguration $_.FullName }
        }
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
$PREFIX        = 'iis-machinekey'
$MUTEX_NAME    = 'Global\brk-' + $PREFIX
$STATES        = @('explicit-keys','explicit-keys-incomplete','no-explicit-keys','incomplete','not-applicable','error','in-progress')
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
    if ($types -contains 'Explicit Machine Key') { $conclusion = if ($partial) { 'explicit-keys-incomplete' } else { 'explicit-keys' } }
    elseif ($partial) { $conclusion = 'incomplete' }
    elseif ($notApplicable) { $conclusion = 'not-applicable' }
    else { $conclusion = 'no-explicit-keys' }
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

# SIG # Begin signature block
# MIIrSAYJKoZIhvcNAQcCoIIrOTCCKzUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCB+qrVl8H4XNTx+
# gjM6Q3tyoEs1kOHz1sq4nCbh/wI3uqCCEu4wggXdMIIDxaADAgECAgh7LJvTFoAy
# mTANBgkqhkiG9w0BAQsFADB8MQswCQYDVQQGEwJVUzEOMAwGA1UECAwFVGV4YXMx
# EDAOBgNVBAcMB0hvdXN0b24xGDAWBgNVBAoMD1NTTCBDb3Jwb3JhdGlvbjExMC8G
# A1UEAwwoU1NMLmNvbSBSb290IENlcnRpZmljYXRpb24gQXV0aG9yaXR5IFJTQTAe
# Fw0xNjAyMTIxNzM5MzlaFw00MTAyMTIxNzM5MzlaMHwxCzAJBgNVBAYTAlVTMQ4w
# DAYDVQQIDAVUZXhhczEQMA4GA1UEBwwHSG91c3RvbjEYMBYGA1UECgwPU1NMIENv
# cnBvcmF0aW9uMTEwLwYDVQQDDChTU0wuY29tIFJvb3QgQ2VydGlmaWNhdGlvbiBB
# dXRob3JpdHkgUlNBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA+Q/d
# oyt9y9Aq/uxnhabnLhu6d+Hj9a+k7PpKXZHEV0drGHdrdvL9k+Q9D8IWngtmw1aU
# nheDhc5W7/IW/QBi9SIJVOhlF05BueBPRpeqG8i4bmJeabFf2yoCfvxsyvNB2O3Q
# 6Pw/YUjtsAMUHRAOSxngu07shmX/NvNeZwILnYZVYf16OO3+4hkAt2+hUGJ1dDyg
# +sglkrRueiLH+B6h47LdkTGrKx0E/6VKBDfphaQzK/3i1lU0fBmkSmjHsqjTt8qh
# k4jrwZe8jPkd2SKEJHTHBD1qqSmTzOu4W+H+XyWqNFjIwSNUnRuYEcM4nH49hmyl
# D0CGfAL0XAJPKMuucZ8POsgz/hElNer8usVgPdl8GNWyqdN1eANyIso6wx/vLOUu
# qfqeLLZRRv2vA9bqYGjqhRY2a4XpHsCz3cQk3IAqgUFtlD7I4MmBQQCeXr9/xQiY
# ohgsQkCz+W84J0tOgPQ9gUfgiHzqHM61dVxRLhwrfxpyKOcAtdF0xtfkn60Hk7ZT
# NTX8N+TD9l0WviFz3pIK+KBjaryWkmo++LxlVZve9Q2JJgT8JRqmJWnLwm3KfOJZ
# X5es6+8uyLzXG1k8K8zyGciTaydjGc/86Sb4ynGbf5P+NGeETpnr/LN4CTNwumam
# du0bc+sapQ3EIhMglFYKTixsTrH9z5wJuqIz7YcCAwEAAaNjMGEwHQYDVR0OBBYE
# FN0ECQei9Xp9UlMSkpXuOIAlDaZZMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0jBBgw
# FoAU3QQJB6L1en1SUxKSle44gCUNplkwDgYDVR0PAQH/BAQDAgGGMA0GCSqGSIb3
# DQEBCwUAA4ICAQAgGBGUKfsmnRweHnBh8ZVyk3EkrWiTWI4yrxuzcAP8JSt0hZA9
# eGr0uYullzu1GJG7Hqf5QFuR+VWZrx4R0Fwdp2bjsZQHDDI5puobsHnYHZxwROOK
# 3cT5lR+KOEM/AYWlR6c9RrK85SJo93uc2Cw+CiHILTOsv8WBmTF0wXVxxb6x8CNF
# 9J1r/BljnaO8BMYYCyW7U4kPs4BQ3kXuRH+rlHhkmNP2KN2H2HBldPsOuRPrpw9h
# qTKWzN677WNMGLupQPegVG4giHF1GOp6tDRy4CMnd1y2kOqGJUCr7zMPy5+CvqIg
# +/a1LRrmwoWxdA/7yGUCpFIBR91JIsG/2OtrrH7e7GMzFbcjCI/GD41BWt2OxbmP
# 5UU/eNu60htAsf5xTT/ggaK6XrTsFeCT3QgffuFVmQsh3pOeCvvmo0m9NjD+53ey
# oHWXtS2BiBdlIPfakACfyVLMMso1fPU9D9gr1/UmbMkGNJYW6nBZGjJ5eQu2iH8P
# Ukg9v2zYokQu0U63cljTiROV/kSr+NeLG26cvCygW9VqAK9fN+HV+hALmJyG5yaP
# zvDsbopXC4DjTrLAoGNhkLpVaDd0araS25+hhiK2ZScO7LafQmDkZ8K12kELxNOL
# YRu8+h+RK9dEB166KazZxenvU0ha64DxKFghzbAGVfsnP1OQcKkEHlcnuTCCBnIw
# ggRaoAMCAQICCGQzUdPHOJ8IMA0GCSqGSIb3DQEBCwUAMHwxCzAJBgNVBAYTAlVT
# MQ4wDAYDVQQIDAVUZXhhczEQMA4GA1UEBwwHSG91c3RvbjEYMBYGA1UECgwPU1NM
# IENvcnBvcmF0aW9uMTEwLwYDVQQDDChTU0wuY29tIFJvb3QgQ2VydGlmaWNhdGlv
# biBBdXRob3JpdHkgUlNBMB4XDTE2MDYyNDIwNDQzMFoXDTMxMDYyNDIwNDQzMFow
# eDELMAkGA1UEBhMCVVMxDjAMBgNVBAgMBVRleGFzMRAwDgYDVQQHDAdIb3VzdG9u
# MREwDwYDVQQKDAhTU0wgQ29ycDE0MDIGA1UEAwwrU1NMLmNvbSBDb2RlIFNpZ25p
# bmcgSW50ZXJtZWRpYXRlIENBIFJTQSBSMTCCAiIwDQYJKoZIhvcNAQEBBQADggIP
# ADCCAgoCggIBAJ+DE3OqsMZtIcvbi3qHdNBx3I6Xcprku4g0tN2AA8YvRaR0mr8e
# D1Dqnm1485/6USapPZ3RspRXPvs5iRuRK1bvZ8vmC+MOOYzGNfSMPd0l6QGsF0J9
# WBZA3PnVKEQdlWQwYTpk8pfXc0x9eyMCbfN161U9b6otxK++dKxd/mq2/OpceekP
# Q5y1UgUP7z6xsY/QSa2m40IZVD/zLw6hy3z+E/kjOdolHLg+AEo6bzIwN2Qex651
# B9hV0hjJDoq8o1zwfAqnhYHCDq+PmVzTYCW8g1ppHCUTzXL165yAm9wsZ8TdyQmY
# 1XPrxCGj5TKOPi9SmMZgN2SMsm9KVHIYzCeH+s11omMhTLU9ZP0rpptVryZMYLS5
# XP6rQ72t0BNmUB8L0omm/9eABvHDEQIzM2EX91Yfji87aOcV8XdWSimeA9rCKyZh
# MlugVuVJKY02p/XHUqJWAyAvOHiAvfYGrkE0y5RFvZvHiRgfC7r/qa5qQJkT3e9Q
# 3wG68gTW0DHfNDheV1vIOB5W1KxIpu3/+bjBO+3CJL5EYKd3zdU9mFm0Q+qqYH3N
# wuUv8ev11CDVlzRuXQRrBRHS05KMCSdE7U81MUZ+dBkFYuyJ4+ojcJjk0S/UihMY
# RpNl5Vhz00w9J3oiP8P4o1W3+eaHguxFHsVuOnyxTrmraPebY9WRQbypAgMBAAGj
# gfswgfgwDwYDVR0TAQH/BAUwAwEB/zAfBgNVHSMEGDAWgBTdBAkHovV6fVJTEpKV
# 7jiAJQ2mWTAwBggrBgEFBQcBAQQkMCIwIAYIKwYBBQUHMAGGFGh0dHA6Ly9vY3Nw
# cy5zc2wuY29tMBEGA1UdIAQKMAgwBgYEVR0gADATBgNVHSUEDDAKBggrBgEFBQcD
# AzA7BgNVHR8ENDAyMDCgLqAshipodHRwOi8vY3Jscy5zc2wuY29tL3NzbC5jb20t
# cnNhLVJvb3RDQS5jcmwwHQYDVR0OBBYEFFTC/hCVAJPNavXnwNfZsku4jwzjMA4G
# A1UdDwEB/wQEAwIBhjANBgkqhkiG9w0BAQsFAAOCAgEA9Q8mh3CvmaLK9dbJ8I1m
# PTmC04gj2IK/j1SEJ7bTgwfXnieJTYSOVNEg7mBD21dCPMewlfa+zOqjPY5PBsYr
# WYZ/63MbyuVAJuA9b8z2vXHGzX0OIEA51gXSr5QIv3/CUbcrtXuDIfBj2uWc4Wku
# dR1Oy2Ee9aUz3wKdFdntaZNXukZFLoC8Zb7nEj7eR/+QnBCt9laypNT61vwuvJch
# s3aD0pH6BlDRsYAogP7brQ9n7fh93NlwW3q6aLWzSmYXj+fw51fdaf68XuHVjJ8T
# u5WaFft5K4XVbT5nR24bB1z7VEUPFhEuEcOwvLVuHDNXlB7+QjRGjjFQTtszV5X6
# OOTmEturWC5Ft9kiyvRaR0ksKOhPjEI8ZGjp5kOsGZGpxxOCX/xxCje3nVB7PF33
# olKCNeS159MKb2v+jfmk19UdS+d9Ygj42desmUnbtYRBFC72LmCXU0ua/vGIenS6
# nnXp4NqnycwsO3tMCnjPlPc2YLaDPIpUy04NaCqUEXUmFOogN8zreRd2VXhxbeJJ
# ODM32+RsWccjYua8zi5US/1eAyrI3R5LcUTQdT4xYmWLKabtJOF6HYQ0f6QXfLSs
# fT81WMvDvxrdn1RWbUXlU/OIiisxo8o+UNEANOwnCMNnxlzoaL/PLhZluDxm/zuy
# lauajZ3MlPDteFB/7GRHo50wggaTMIIEe6ADAgECAhAT9ChHl7y3Divu0kiVDccj
# MA0GCSqGSIb3DQEBCwUAMHgxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhhczEQ
# MA4GA1UEBwwHSG91c3RvbjERMA8GA1UECgwIU1NMIENvcnAxNDAyBgNVBAMMK1NT
# TC5jb20gQ29kZSBTaWduaW5nIEludGVybWVkaWF0ZSBDQSBSU0EgUjEwHhcNMjYx
# MDI5MTQ1NjQyWhcNMjcxMDI5MTQ1NjQyWjB6MQswCQYDVQQGEwJVUzEQMA4GA1UE
# CAwHR2VvcmdpYTETMBEGA1UEBwwKU3RhdGVzYm9ybzEhMB8GA1UECgwYQnVpbGQg
# QnJlYWsgQXV0b21hdGUgTExDMSEwHwYDVQQDDBhCdWlsZCBCcmVhayBBdXRvbWF0
# ZSBMTEMwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAwggGKAoIBgQCcdsNyqvAPwN4s
# hL0BB5Cqhnfjq6owX67Q0eKQC207l2eXFd5ZhJrup0yu0DofSSzH6viqHkqXHxyq
# HX4esjrEf3YRsDlFyxsD7y5mT/qzABzY3TcBftZN50ge2YU43CVQzZh9VWY6QOp5
# IMtwh1dToo8OR2qY+upOgvtrSvSc8opOOUvnPLXhY9iDJYKkT2pxK/PNDr6XcTdu
# Sx61Xmfrx8f/UKqi/Pc08SiR2q5CpRPUaOozaqll8Q6Gnf0pcZ8+tWw9qTq+YwSf
# mWtI0omH8JgBp2rYE/6WFO86/1OglW5ofIKRDuO/u3UtWaf/J65v5RWNLrCQIXdE
# yoZkgrA5Jrx6MCNFNL2zWsh/anNvxzjBaYiJpT5+FUdn/lWS1KvcQP++FPmcZ7ju
# GtgPwjj48wEwXBz+HB+Ar7DFzJ5ZCHvBDm8Tpx7cfaRGsBe45239sF2Wkxq4w/ro
# dDMTnwVhwRypxBCGFdwgX1cVSuSCUUv2cD2T5+bsKDyx8+5JnNkCAwEAAaOCAZUw
# ggGRMAwGA1UdEwEB/wQCMAAwHwYDVR0jBBgwFoAUVML+EJUAk81q9efA19myS7iP
# DOMwegYIKwYBBQUHAQEEbjBsMEgGCCsGAQUFBzAChjxodHRwOi8vY2VydC5zc2wu
# Y29tL1NTTGNvbS1TdWJDQS1Db2RlU2lnbmluZy1SU0EtNDA5Ni1SMS5jZXIwIAYI
# KwYBBQUHMAGGFGh0dHA6Ly9vY3Nwcy5zc2wuY29tMFEGA1UdIARKMEgwCAYGZ4EM
# AQQBMDwGDCsGAQQBgqkwAQMDATAsMCoGCCsGAQUFBwIBFh5odHRwczovL3d3dy5z
# c2wuY29tL3JlcG9zaXRvcnkwEwYDVR0lBAwwCgYIKwYBBQUHAwMwTQYDVR0fBEYw
# RDBCoECgPoY8aHR0cDovL2NybHMuc3NsLmNvbS9TU0xjb20tU3ViQ0EtQ29kZVNp
# Z25pbmctUlNBLTQwOTYtUjEuY3JsMB0GA1UdDgQWBBRIETUnM3jGAOw9mC7EHZDx
# Sm1rvzAOBgNVHQ8BAf8EBAMCB4AwDQYJKoZIhvcNAQELBQADggIBAANyUqcd4U61
# kSPTNpLJDGbvR5dd4tUdO+qItTjaIZ4A+HsfIK1d1dGydVWUQ1rrLSpP+hregeio
# VLR+jmP6B/+Xk8vZ47R8NtPy21Zy613NUuCJ+WBbrnBYmOyiUjYlOGfDoIR59rZo
# rhexIE67w+qr7PmhDCsdhCRxC4yhxcvQWFuxmNB6zBwgW5ThtOBFJnFMqXYwyQVA
# l40CHhn2rmjzWoSGQJ7lkXi2Ue0mdJKaJCi4UE4tSZTOzpqfu66ikMCaLOr/9ljI
# e+UFEKaFyDDqkZKPsxT9xBEPRW4gW9zCLsW29+/6FIgq61O+8fP0iz2WJblfKOJy
# t/H7kz4qz/E89v4ePdApi8D5LXeenU65G8tR0tXXAldXctbT7XVA1XlUGNvgxbVJ
# Mi7A/4zwGW+f1V6aToObxHZheY2RxroBiCXnAWWLDGo2/cCSRzNHdS9exJU0Nzw5
# ralkBiZBsysNsd3qN2qbo6y4rrUkRxTJxD0XDODeFp9KCojf5Wdw2GiXRdL5LHPM
# /3hxwoag+NopCG3Bc0laKNPPC/GrhazGsGCDyC0oGALjstCdzE4YGIKbH6lPOFhw
# wzqSwxap5yJzg1IeEzeO9D8qOfk9lYYJKpQIlZeD5eJ9RkNvMFihsX8dzXPWrO09
# Vo1fLeU+VZOKyjo4duiuFlqmaRhi5Pl2MYIXsDCCF6wCAQEwgYwweDELMAkGA1UE
# BhMCVVMxDjAMBgNVBAgMBVRleGFzMRAwDgYDVQQHDAdIb3VzdG9uMREwDwYDVQQK
# DAhTU0wgQ29ycDE0MDIGA1UEAwwrU1NMLmNvbSBDb2RlIFNpZ25pbmcgSW50ZXJt
# ZWRpYXRlIENBIFJTQSBSMQIQE/QoR5e8tw4r7tJIlQ3HIzANBglghkgBZQMEAgEF
# AKCBrzAUBgorBgEEAYI3AgEMMQYwBKECgAAwGQYJKoZIhvcNAQkDMQwGCisGAQQB
# gjcCAQQwHAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLQYJKoZIhvcNAQk0
# MSAwHjANBglghkgBZQMEAgEFAKENBgkqhkiG9w0BAQsFADAvBgkqhkiG9w0BCQQx
# IgQg4wd5bdp0fdLRSdbd2FcZcNxUMEpf4HUXmxIX0xHhUkUwDQYJKoZIhvcNAQEL
# BQAEggGAB3sG7HrgmQ7vZ6v2nGdq5AT9ziZH3fHP2/ejAEfqtF9YgyH5XJNGX2fb
# QC59zaJcpV9sshZlzfrg9cyWEcsV3DGBbRxAZeI6R4+h5WXsVwyEZRbWnFPV91JW
# Rx8Tlz3KABU9Rgcmw8yfr6YHZigfO3d8N+cG6ddhjyNv51kZMjCwv86FtUvuVRt0
# fxZb/MJfl7meByEmB7lEDx9u195V++DSzP9f3+Dao44lWy/zzkvk5i6RouPyFvJC
# 3VhvgkWhl21/Dv3sA/SYB66aF6SwrDDXSmDw1ajeyTGdB3cDko90QDb8/C5+Q7Yo
# +XUGXNeMHj6Y+CoN6AfKIaLXxU7sXXCF+XCV1x/csWkpMkLpyS/xpsO6b/LZAvdU
# STL6kyO/gZWWyp4qUv2kNHVNKQhbiSl+9nNgV26MPAPV7WD/zydnQLXC3njqSPVE
# vP71yKc92d3woyr7Y0XG3PmQbt7l4UgZ4O2FceTKmyQBea951QphruL/f/vzXSBp
# wdO4cmqfoYIUwjCCFL4GCisGAQQBgjcDAwExghSuMIIUqgYJKoZIhvcNAQcCoIIU
# mzCCFJcCAQMxDTALBglghkgBZQMEAgEwfwYLKoZIhvcNAQkQAQSgcARuMGwCAQEG
# DCsGAQQBgqkwAQMGATAxMA0GCWCGSAFlAwQCAQUABCDEg9+6RRF9jqO6QP4+L7d0
# 1NRn/I8LSY2Ejc0ggQ/3yAIId0iXtLEnOGIYDzIwMjYxMjEwMTUxMTI1WjADAgEB
# AgYBomCCWcGgghGnMIIE8zCCAtugAwIBAgIQVEP4N71a7hgBhHK4XNqO4zANBgkq
# hkiG9w0BAQsFADByMQswCQYDVQQGEwJVUzEOMAwGA1UECAwFVGV4YXMxEDAOBgNV
# BAcMB0hvdXN0b24xETAPBgNVBAoMCFNTTCBDb3JwMS4wLAYDVQQDDCVTU0wuY29t
# IFRpbWVzdGFtcGluZyBJc3N1aW5nIFJTQSBDQSAyMB4XDTI2MDYxMjE3MjI0NloX
# DTM2MDYwOTE3MjI0NVowbjELMAkGA1UEBhMCVVMxDjAMBgNVBAgMBVRleGFzMRAw
# DgYDVQQHDAdIb3VzdG9uMREwDwYDVQQKDAhTU0wgQ29ycDEqMCgGA1UEAwwhU1NM
# LmNvbSBUaW1lc3RhbXBpbmcgVW5pdCAyMDI2IEUxMFkwEwYHKoZIzj0CAQYIKoZI
# zj0DAQcDQgAE6CWLuGYTLkiSOPMLNskOBthXsIhRSA46feOQwvSLcDaNh6vxUzBK
# Ex1KdFBRFs7OHrnH/K0VA6MbDQIFpUg0PaOCAVIwggFOMB8GA1UdIwQYMBaAFHCa
# ZcFDgKP86bFkiW7xMJwJIcl8ME0GCCsGAQUFBwEBBEEwPzA9BggrBgEFBQcwAoYx
# aHR0cDovL2NlcnQuc3NsLmNvbS9TU0wuY29tLXRpbWVTdGFtcGluZy1JLVIyLmNl
# cjBRBgNVHSAESjBIMDwGDCsGAQQBgqkwAQMGATAsMCoGCCsGAQUFBwIBFh5odHRw
# czovL3d3dy5zc2wuY29tL3JlcG9zaXRvcnkwCAYGZ4EMAQQCMBYGA1UdJQEB/wQM
# MAoGCCsGAQUFBwMIMEIGA1UdHwQ7MDkwN6A1oDOGMWh0dHA6Ly9jcmxzLnNzbC5j
# b20vU1NMLmNvbS10aW1lU3RhbXBpbmctSS1SMi5jcmwwHQYDVR0OBBYEFCesA1a6
# KGq6FzuDPUB/eagk7MM8MA4GA1UdDwEB/wQEAwIHgDANBgkqhkiG9w0BAQsFAAOC
# AgEAT3ZuzvwDnsIZTXBn+hjmuBXgzB12fbYxT9uYe6ZvhvpbZWKcyDQgacETkPw8
# k6yeqnYCYyFZ063lMPEqAhAD2nMG614Zh7PtHW9DWqfsgivxbPYBeN+t7UxgkYT3
# expbWMdPEqBtWVyHOvLcKvMxgJWfJjANwVkwVDfky/j7cf28+iimN8PKc7S/u8/L
# enRRnV2W2YfncRnkz9Cfs5nRDzaZguiHrrp2GxwgnNQSH4GBjHOl3PzLsnVbGoZK
# i4ZEjgXups4mGGOK7+GB2HAlQn+OS944cHqlkH0gElt2WezoCNRpELph9qaxuBnj
# SEqXWWfgE6yGBwO0uxKNqpWVTHmAwr6SvBPofxubXIuEn9ivR4CLOuAxUSrJ41ZB
# g/qqG0oJjF6GkRKbxq7cyWSkEZYJhmKCg2Hg5fXHagOxiwbmn5JPZ1vhWCrbk3v/
# dTx2gvTK5+erC5H9/rTcljUI776yd2rfhjfkpvyAsbtXs4D7nrnw8i9wor5+fdtR
# SJBVxqzLmykFftoL0Up2Q++tyKCUdribdcnrB4HKS3s+t3AjdcbA06DCL8GifQi9
# fL0yRBRNlA4o6BP+Sr755MaCNjURYZDvDyxJHBBT7cqjZIwsiR8s+6860noFbBBt
# dge2Iw7CPC/1Q31I27hVolS7B0yao3v8X2MtWy3msZlXTcEwggXdMIIDxaADAgEC
# Agh7LJvTFoAymTANBgkqhkiG9w0BAQsFADB8MQswCQYDVQQGEwJVUzEOMAwGA1UE
# CAwFVGV4YXMxEDAOBgNVBAcMB0hvdXN0b24xGDAWBgNVBAoMD1NTTCBDb3Jwb3Jh
# dGlvbjExMC8GA1UEAwwoU1NMLmNvbSBSb290IENlcnRpZmljYXRpb24gQXV0aG9y
# aXR5IFJTQTAeFw0xNjAyMTIxNzM5MzlaFw00MTAyMTIxNzM5MzlaMHwxCzAJBgNV
# BAYTAlVTMQ4wDAYDVQQIDAVUZXhhczEQMA4GA1UEBwwHSG91c3RvbjEYMBYGA1UE
# CgwPU1NMIENvcnBvcmF0aW9uMTEwLwYDVQQDDChTU0wuY29tIFJvb3QgQ2VydGlm
# aWNhdGlvbiBBdXRob3JpdHkgUlNBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIIC
# CgKCAgEA+Q/doyt9y9Aq/uxnhabnLhu6d+Hj9a+k7PpKXZHEV0drGHdrdvL9k+Q9
# D8IWngtmw1aUnheDhc5W7/IW/QBi9SIJVOhlF05BueBPRpeqG8i4bmJeabFf2yoC
# fvxsyvNB2O3Q6Pw/YUjtsAMUHRAOSxngu07shmX/NvNeZwILnYZVYf16OO3+4hkA
# t2+hUGJ1dDyg+sglkrRueiLH+B6h47LdkTGrKx0E/6VKBDfphaQzK/3i1lU0fBmk
# SmjHsqjTt8qhk4jrwZe8jPkd2SKEJHTHBD1qqSmTzOu4W+H+XyWqNFjIwSNUnRuY
# EcM4nH49hmylD0CGfAL0XAJPKMuucZ8POsgz/hElNer8usVgPdl8GNWyqdN1eANy
# Iso6wx/vLOUuqfqeLLZRRv2vA9bqYGjqhRY2a4XpHsCz3cQk3IAqgUFtlD7I4MmB
# QQCeXr9/xQiYohgsQkCz+W84J0tOgPQ9gUfgiHzqHM61dVxRLhwrfxpyKOcAtdF0
# xtfkn60Hk7ZTNTX8N+TD9l0WviFz3pIK+KBjaryWkmo++LxlVZve9Q2JJgT8JRqm
# JWnLwm3KfOJZX5es6+8uyLzXG1k8K8zyGciTaydjGc/86Sb4ynGbf5P+NGeETpnr
# /LN4CTNwumamdu0bc+sapQ3EIhMglFYKTixsTrH9z5wJuqIz7YcCAwEAAaNjMGEw
# HQYDVR0OBBYEFN0ECQei9Xp9UlMSkpXuOIAlDaZZMA8GA1UdEwEB/wQFMAMBAf8w
# HwYDVR0jBBgwFoAU3QQJB6L1en1SUxKSle44gCUNplkwDgYDVR0PAQH/BAQDAgGG
# MA0GCSqGSIb3DQEBCwUAA4ICAQAgGBGUKfsmnRweHnBh8ZVyk3EkrWiTWI4yrxuz
# cAP8JSt0hZA9eGr0uYullzu1GJG7Hqf5QFuR+VWZrx4R0Fwdp2bjsZQHDDI5puob
# sHnYHZxwROOK3cT5lR+KOEM/AYWlR6c9RrK85SJo93uc2Cw+CiHILTOsv8WBmTF0
# wXVxxb6x8CNF9J1r/BljnaO8BMYYCyW7U4kPs4BQ3kXuRH+rlHhkmNP2KN2H2HBl
# dPsOuRPrpw9hqTKWzN677WNMGLupQPegVG4giHF1GOp6tDRy4CMnd1y2kOqGJUCr
# 7zMPy5+CvqIg+/a1LRrmwoWxdA/7yGUCpFIBR91JIsG/2OtrrH7e7GMzFbcjCI/G
# D41BWt2OxbmP5UU/eNu60htAsf5xTT/ggaK6XrTsFeCT3QgffuFVmQsh3pOeCvvm
# o0m9NjD+53eyoHWXtS2BiBdlIPfakACfyVLMMso1fPU9D9gr1/UmbMkGNJYW6nBZ
# GjJ5eQu2iH8PUkg9v2zYokQu0U63cljTiROV/kSr+NeLG26cvCygW9VqAK9fN+HV
# +hALmJyG5yaPzvDsbopXC4DjTrLAoGNhkLpVaDd0araS25+hhiK2ZScO7LafQmDk
# Z8K12kELxNOLYRu8+h+RK9dEB166KazZxenvU0ha64DxKFghzbAGVfsnP1OQcKkE
# HlcnuTCCBsswggSzoAMCAQICEFKdu8K4iYf1g4DgsOuiBjYwDQYJKoZIhvcNAQEL
# BQAwfDELMAkGA1UEBhMCVVMxDjAMBgNVBAgMBVRleGFzMRAwDgYDVQQHDAdIb3Vz
# dG9uMRgwFgYDVQQKDA9TU0wgQ29ycG9yYXRpb24xMTAvBgNVBAMMKFNTTC5jb20g
# Um9vdCBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eSBSU0EwHhcNMjYwNjEyMTY0MjE1
# WhcNNDEwMjEyMTczOTM5WjByMQswCQYDVQQGEwJVUzEOMAwGA1UECAwFVGV4YXMx
# EDAOBgNVBAcMB0hvdXN0b24xETAPBgNVBAoMCFNTTCBDb3JwMS4wLAYDVQQDDCVT
# U0wuY29tIFRpbWVzdGFtcGluZyBJc3N1aW5nIFJTQSBDQSAyMIICIjANBgkqhkiG
# 9w0BAQEFAAOCAg8AMIICCgKCAgEAny+r5nNNkLwxRps2B3laUGNU9y7vWiJ5013y
# f0iXz65bQdwa9bjj8l/SkeXqHGqfSh2Foae+80E8mDEf93oIwjsy2CX2cXmKxqtF
# 8HJGYB4f6yRhKED50wkbOysL02IXf+/EZna44jffhhVz4OU/k52xQ/PnIg/uFhc2
# Wk+Sc/CHqAr+lYVkPz7Ly5RqB9f1RKGr9JC37W1LgVdHC50dNIdsa3QXPhltYZub
# R3npE4Bbfi0joUW5n5O0ayweN45R/YVLxA0YGlp1OHVfVnsqXq8bhnw1Lc4kjJ6X
# OgXlOlw/a8ze57TvbduZl3ehewTmvO0Aky/nqOWDS9IPPxdxdG6vprBbSuHlxNAN
# BAbHTiFgkfZmf0dZYlT/AnZIoFxAq0HILPolf4OgWgET76SiWSlm2XYRIXwVjpeq
# G0plvXwRIQBzSiEJj7QeQFnCvHx4gQMINvN3+yG/1rxhEbajGve0tTP3lX4PPOHV
# AE0QJp4ZzPI1YYJkhVRriVVxVRU4Fsg4BPwP6I+YLmHb1tZ4RLwOFNLh/gJYDgPl
# ChCoxOogFxXgwPZZrDyERYB0aeOexW0OKacN4RRu9cqF2KKu/Ab5AL7eYDLVGUPr
# EEyYbIMApVKqpebc0/jDQniC+3rkauRAjgVc8m1ip/CQgG1Dw4Z9ulVRAY9VR6Za
# 26LsTbUCAwEAAaOCAVEwggFNMBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0jBBgw
# FoAU3QQJB6L1en1SUxKSle44gCUNplkwTQYIKwYBBQUHAQEEQTA/MD0GCCsGAQUF
# BzAChjFodHRwOi8vY2VydC5zc2wuY29tL1NTTGNvbS1Sb290Q0EtUlNBLTQwOTYt
# UjEuY2VyMD8GA1UdIAQ4MDYwNAYEVR0gADAsMCoGCCsGAQUFBwIBFh5odHRwczov
# L3d3dy5zc2wuY29tL3JlcG9zaXRvcnkwEwYDVR0lBAwwCgYIKwYBBQUHAwgwQgYD
# VR0fBDswOTA3oDWgM4YxaHR0cDovL2NybHMuc3NsLmNvbS9TU0xjb20tUm9vdENB
# LVJTQS00MDk2LVIxLmNybDAdBgNVHQ4EFgQUcJplwUOAo/zpsWSJbvEwnAkhyXww
# DgYDVR0PAQH/BAQDAgGGMA0GCSqGSIb3DQEBCwUAA4ICAQBlFFvNMemA6iBiBYo5
# 6IKQjWhWuQaYKuo4qpf0KJNERAt1gz+HsA2SL3xA/V+EA8SRPNP9SvX0is+5mDsp
# pYvpKyYGqYP36YFW0mbF1F0ZtXxumCUUO/ZV5mBNKDf5Q4PY7Qb0eWAepUc0rNJr
# /Mvn5ZiXfJPxDb2xmcg8aRD652/nr+Ork2UBP0E43iJdI4LF7Vs29R3SGRLYZOxM
# 15DI4QebsKRl0KDlf4OmYGCKc7umTxibkZtN1C1KWgnf9jadU/JwnySaYEBgx6/v
# +FVC6SGONziY7TcvI9MV+qYxHUPlOm6AaQP2dS4bjWXnm86ldCbUkxtOACumSfT9
# 7077JNiVa7PZ1IBkd/2PE1AC8gs7U+/Yk1BN9XRPIi15k/uA1xF9oeee5KGjyiGK
# kqIT7W8QkgUT5zeCinFKkcKafZMcROSVYpXtmtQqGGR2g4uPYqJ0K1hms6gJXrHt
# /34p8M9PrV8oNWe0Zl1ErDMtXndUg3qhJL4pA3ZUlo7w5lM5ml+A7ijr/3Gk2v4Q
# RoDeE2ShmTXdHgtqo8L/fT119mYcETycE2NYGRXsBl3N0rzDsHRr8P3TrprqhRrX
# 04iS0P7eQ+lDxgS3yhGn3OzWGhDt9Gf2x1qe0/qdhFAVOkXxzMZz4Uat6xsAfzX0
# +/m8GEKW5Ojw/HY+kLvVwzSPOzGCAlUwggJRAgEBMIGGMHIxCzAJBgNVBAYTAlVT
# MQ4wDAYDVQQIDAVUZXhhczEQMA4GA1UEBwwHSG91c3RvbjERMA8GA1UECgwIU1NM
# IENvcnAxLjAsBgNVBAMMJVNTTC5jb20gVGltZXN0YW1waW5nIElzc3VpbmcgUlNB
# IENBIDICEFRD+De9Wu4YAYRyuFzajuMwCwYJYIZIAWUDBAIBoIIBYDAaBgkqhkiG
# 9w0BCQMxDQYLKoZIhvcNAQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI2MTIxMDE1MTEy
# NVowKAYJKoZIhvcNAQk0MRswGTALBglghkgBZQMEAgGhCgYIKoZIzj0EAwIwLwYJ
# KoZIhvcNAQkEMSIEIGnl2jG9qgRSE3rfmVOPGDW08LWg17drGWUXPcIKqxSqMIHI
# BgsqhkiG9w0BCRACLzGBuDCBtTCBsjCBrwQgV0/qF6r6XnxqK5sIyZixc15FCzhz
# ykTmokygkw5j87AwgYowdqR0MHIxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhh
# czEQMA4GA1UEBwwHSG91c3RvbjERMA8GA1UECgwIU1NMIENvcnAxLjAsBgNVBAMM
# JVNTTC5jb20gVGltZXN0YW1waW5nIElzc3VpbmcgUlNBIENBIDICEFRD+De9Wu4Y
# AYRyuFzajuMwCgYIKoZIzj0EAwIERjBEAiASp3fRkTUd1gcRGulLIbpYBn+RV9l0
# 5Yw+UbszNTd/jQIgEo458/9s2bTGLed2osKZT9PmOeBvvnY8TaFWNnF7cYQ=
# SIG # End signature block
