<#
.SYNOPSIS
	Invoke-IIS2BleedIndicators publishes IIS2Bleed Indicators conclusion artifacts.
	# LICENSE #
	Copyright (C) 2026 - Brent Henderson - Build Break Automate LLC. - https://buildbreakautomate.com
	Need help with implementation? Contact me at https://buildbreakautomate.com/index.php/need-help/ for implementation / consulting services.
	Always happy to meet new people; add me on LinkedIn at https://www.linkedin.com/in/brentmhenderson/.
	This program is free software: you can redistribute it and/or modify it under the terms of the GNU Lesser General Public License as published 
	by the Free Software Foundation, either version 3 of the License, or any later version. This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
	You should have received a copy of the GNU Lesser General Public License along with this program. If not, see <http://www.gnu.org/licenses/>.
.DESCRIPTION
	Assess CVE-2026-145705 OS build and hunt for documented W3C response anomalies.
.PARAMETER LookbackDays
	URL-encoded or plain numeric lookback (default 14; 1-365).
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
	Value is inventory, OS build or hit count. Correlation is a lead, not evidence that sensitive bytes were returned.
	Cooperative time budget; blocking filesystem calls can exceed it. Local reads only.
#>

#Requires -Version 5.1

param(
    [string]$LookbackDays = '14',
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
        # Exposure assessment is independent of IIS: other HTTP.sys consumers may be affected.
        $os = Get-OSDetails
        $floors = @{17763=9623;19044=7940;19045=7940;20348=6016;26200=10248;26300=10248;28000=3779}
        $floor = $null; $hotpatchFloor = $null
        if ($os.Build -eq 26100) {
            if ($os.Server) { $floor = 34029; $hotpatchFloor = 33917 }
            else { $floor = 10248; $hotpatchFloor = 10185 }
        } elseif ($floors.ContainsKey($os.Build)) {
            $floor = $floors[$os.Build]
            if ($os.Build -in @(26200,26300)) { $hotpatchFloor = 10185 }
        }
        $buildString = '{0}.{1}' -f $os.Build,$os.UBR
        if ($null -eq $floor) { Add-SensorRow 'Scan Incomplete' 'OS build not mapped in advisory' $buildString }
        elseif ($os.UBR -ge $floor) { Add-SensorRow 'At Or Above Fixed Build' "Windows full update floor: $($os.Build).$floor" $buildString }
        elseif ($hotpatchFloor -and $os.UBR -ge $hotpatchFloor) { Add-SensorRow 'Scan Incomplete' 'Possible hotpatch branch; verify servicing channel and applicable KB' $buildString }
        else { Add-SensorRow 'Below Fixed Build' "Windows full update floor: $($os.Build).$floor" $buildString }
        $http = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
        foreach ($name in @('EnableHttp2Tls','EnableHttp2Cleartext','EnableHttp3')) {
            $prop = if ($http) { $http.PSObject.Properties[$name] } else { $null }
            $value = if ($prop) { [string]$prop.Value } else { 'Not configured' }
            Add-SensorRow 'Inventory' ('HTTP.sys registry: ' + $name) $value
        }
        Get-RestartEvidence
        $config = Get-IISConfiguration
        if (-not $config) { Add-SensorRow 'Scan Incomplete' 'IIS log hunt unavailable; other HTTP.sys consumers not inspected'; return }
        $sites = $config.SelectSingleNode('/configuration/system.applicationHost/sites')
        $logMode = $config.SelectSingleNode('/configuration/system.applicationHost/log')
        if ($logMode -and $logMode.HasAttribute('centralLogFileMode') -and $logMode.GetAttribute('centralLogFileMode') -ne 'Site') { Add-SensorRow 'Scan Incomplete' 'Central IIS logging not supported'; return }
        $cutoff = [datetime]::UtcNow.AddDays(-$days)
        $defaultNode = $sites.SelectSingleNode('siteDefaults/logFile')
        $roots = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($site in $sites.SelectNodes('site')) {
            $log = $site.SelectSingleNode('logFile'); $dir = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
            $format = 'W3C'; $enabled = 'true'; $target = 'File'
            foreach ($node in @($defaultNode,$log)) {
                if (-not $node) { continue }
                if ($node.HasAttribute('directory')) { $dir = $node.GetAttribute('directory') }
                if ($node.HasAttribute('logFormat')) { $format = $node.GetAttribute('logFormat') }
                if ($node.HasAttribute('enabled')) { $enabled = $node.GetAttribute('enabled') }
                if ($node.HasAttribute('logTargetW3C')) { $target = $node.GetAttribute('logTargetW3C') }
            }
            if ($format -ne 'W3C' -or $enabled -eq 'false' -or $target -notmatch 'File') { Add-SensorRow 'Scan Incomplete' ('W3C file logging unavailable for site ID ' + $site.GetAttribute('id')); continue }
            $dir = Resolve-NativePath $dir
            if ($dir -notmatch '^[A-Za-z]:\\' -or $dir -match '%[^%]+%') { Add-SensorRow 'Scan Incomplete' 'Non-local or unresolved log directory omitted'; continue }
            [void]$roots.Add((Join-Path $dir ('W3SVC' + $site.GetAttribute('id'))))
        }
        $logs = @(Get-BoundedFiles -Roots @($roots) -Extensions @('.log') | Where-Object { $_.LastWriteTimeUtc -ge $cutoff } | Sort-Object LastWriteTimeUtc -Descending)
        if ($logs.Count -eq 0) { Add-SensorRow 'Scan Incomplete' 'No recent W3C files found'; return }
        foreach ($root in $roots) {
            $prefix = $root.TrimEnd('\') + '\'
            if (-not ($logs | Where-Object { $_.FullName.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)) {
                Add-SensorRow 'Scan Incomplete' "No recent logs for configured site root: $root"
            }
        }
        $events = New-Object 'System.Collections.Generic.List[object]'
        $MAX_EVENTS = 20000
        $rangeFieldSeen = $false; $missingRange = $false; $parsedRows = 0; $stop = $false
        $rangeHits = @{}
        $aggregates = @{}
        foreach ($file in $logs) {
            if ($timer.Elapsed.TotalSeconds -ge $runtime) { Add-SensorRow 'Scan Incomplete' 'Log runtime limit reached'; break }
            $stream = $null; $reader = $null; $fields = @{}; $n = 0; $schemaIssue = $false
            try {
                $stream = [IO.File]::Open($file.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                $reader = [IO.StreamReader]::new($stream,[Text.Encoding]::UTF8,$true,65536)
                while ($null -ne ($line = $reader.ReadLine())) {
                    $n++
                    if (($n % 512) -eq 0 -and $timer.Elapsed.TotalSeconds -ge $runtime) { Add-SensorRow 'Scan Incomplete' 'Log runtime limit reached'; $stop = $true; break }
                    if ($line.StartsWith('#Fields:')) {
                        $fields = @{}; $names = $line.Substring(8).Trim() -split '\s+'
                        for ($i=0; $i -lt $names.Count; $i++) { $fields[$names[$i]] = $i }
                        $rangeName = @($names | Where-Object { $_ -match '^(?:cs\(Range\)|Range|cs-Range)$' }) | Select-Object -First 1
                        if ($rangeName) { $rangeFieldSeen = $true } else { $missingRange = $true }
                        continue
                    }
                    if (-not $line -or $line[0] -eq '#') { continue }
                    $required = @('date','time','c-ip','cs-method','cs-uri-stem','sc-status','sc-win32-status')
                    $missing = @($required | Where-Object { -not $fields.ContainsKey($_) })
                    if ($missing.Count -gt 0) { $schemaIssue = $true; continue }
                    $parts = $line -split '\s+'
                    if ($parts.Count -lt $fields.Count) { $schemaIssue = $true; continue }
                    $date = [datetime]::MinValue
                    if (-not [datetime]::TryParseExact(($parts[$fields['date']]+' '+$parts[$fields['time']]),'yyyy-MM-dd HH:mm:ss',$culture,([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal),[ref]$date)) { $schemaIssue = $true; continue }
                    if ($date -lt $cutoff) { continue }
                    $parsedRows++
                    $status = $parts[$fields['sc-status']]; $win32 = $parts[$fields['sc-win32-status']]
                    $stage = $status -eq '404' -and $win32 -eq '0' -and $parts[$fields['cs-method']] -eq 'GET' -and $parts[$fields['cs-uri-stem']] -match '(?:~|%7e)\d+(?:\.|%2e)'
                    $response = $status -eq '206' -and $win32 -eq '998'
                    # Optional enhanced logging: flag anomalous multiple open-ended ranges, not ordinary single range requests.
                    if ($rangeName -and $status -eq '206') {
                        $range = $parts[$fields[$rangeName]]
                        if ($range -match '(?i)^bytes(?:=|%3d)\d+-(?:,|%2c)(?:\+|%20)*\d+-(?:$|(?:,|%2c))') {
                            $entry = $rangeHits[$file.FullName]
                            if (-not $entry) { $entry = @{Count=0; Last=$date}; $rangeHits[$file.FullName] = $entry }
                            $entry.Count++
                            if ($date -gt $entry.Last) { $entry.Last = $date }
                        }
                    }
                    if ($stage -or $response) {
                        if ($events.Count -ge $MAX_EVENTS) { Add-SensorRow 'Scan Incomplete' 'Correlation event limit reached'; $stop = $true; break }
                        $events.Add([pscustomobject]@{ Key=($file.DirectoryName+'|'+$parts[$fields['c-ip']]); Path=$file.FullName; Time=$date; Stage=$stage; Response=$response })
                    }
                }
                if ($schemaIssue) { Add-SensorRow 'Scan Incomplete' "Missing W3C fields or malformed rows: $($file.FullName)" }
            } catch { Add-SensorRow 'Scan Incomplete' "Cannot read IIS log: $($file.FullName)" }
            finally { if ($reader) { $reader.Dispose() }; if ($stream) { $stream.Dispose() } }
            if ($stop) { break }
        }
        # Aggregate per log, never publish request payloads or client IPs.
        foreach ($group in ($events | Group-Object Key)) {
            $ordered = @($group.Group | Sort-Object Time)
            $stageTimes = @($ordered | Where-Object Stage | ForEach-Object { $_.Time })
            $idx = 0
            foreach ($event in $ordered) {
                if (-not $event.Response) { continue }
                while ($idx -lt $stageTimes.Count -and $stageTimes[$idx] -lt $event.Time.AddSeconds(-30)) { $idx++ }
                $correlated = $idx -lt $stageTimes.Count -and $stageTimes[$idx] -le $event.Time.AddSeconds(30)
                $type = if ($correlated) { 'Correlated IIS2Bleed Indicator' } else { 'Suspicious Partial Response' }
                $key = $type + '|' + $event.Path
                $entry = $aggregates[$key]
                if (-not $entry) { $entry = @{Type=$type; Path=$event.Path; Count=0; Last=$event.Time}; $aggregates[$key] = $entry }
                $entry.Count++
                if ($event.Time -gt $entry.Last) { $entry.Last = $event.Time }
            }
        }
        foreach ($entry in $aggregates.Values) { Add-SensorRow $entry.Type $entry.Path ([string]$entry.Count) (Get-IsoUtc $entry.Last) }
        foreach ($path in $rangeHits.Keys) { $entry = $rangeHits[$path]; Add-SensorRow 'Suspicious Range Header' $path ([string]$entry.Count) (Get-IsoUtc $entry.Last) }
        if ($parsedRows -eq 0) { Add-SensorRow 'Scan Incomplete' 'No eligible W3C data rows parsed' }
        if (-not $rangeFieldSeen -or $missingRange) { Add-SensorRow 'Scan Incomplete' 'Range header missing in some or all log schemas; request-level visibility limited' }
        else { Add-SensorRow 'Inventory' 'Recognized Range header available in inspected log schemas' }
        # Even where logged, this collector does not establish whether bytes were disclosed.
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
$PREFIX        = 'iis2bleed'
$MUTEX_NAME    = 'Global\brk-' + $PREFIX
$STATES        = @('findings','findings-incomplete','below-fixed-build','below-fixed-build-incomplete','review','no-indicators','incomplete','not-applicable','error','in-progress')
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
        $days = Convert-CoreNumericParameter -Value $LookbackDays -Name 'LookbackDays' -Minimum 1 -Maximum 365
        $effectiveDays = $days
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
    $finding = ($types -contains 'Correlated IIS2Bleed Indicator' -or $types -contains 'Suspicious Partial Response' -or $types -contains 'Suspicious Range Header')
    if ($finding) { $conclusion = if ($partial) { 'findings-incomplete' } else { 'findings' } }
    elseif ($types -contains 'Below Fixed Build') { $conclusion = if ($partial) { 'below-fixed-build-incomplete' } else { 'below-fixed-build' } }
    elseif ($partial) { $conclusion = 'incomplete' }
    elseif ($types -contains 'Review') { $conclusion = 'review' }
    else { $conclusion = 'no-indicators' }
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
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCALzQHBIs2J53Vu
# srkQWnIZC6Waz7WWWvfdj51Fgs6rcKCCEu4wggXdMIIDxaADAgECAgh7LJvTFoAy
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
# IgQgyzwaXEDZmZ7dooVc8D3EA9LJX6rbAZNy1Vve91bncPIwDQYJKoZIhvcNAQEL
# BQAEggGAj7OGdDCBgT0vqeLMsQn6D3GpLqXDXDHEoAR+hNkEnwDTMix8pefUWy6K
# VxMTWKDp7iyQLoA7rLBtCKc73aXWK4Tyq1tWuGdrRgS9j6s2BC3PEd4MaPTw7rD/
# e/mgJifiFmMLf39fxtRfy9Xj0LfL9jC3lA+VkYiKOVWq32wmL5fLRoEmnqWU4Dxg
# lDwv2Xqo/G8MgVYvuDqIUwm1NlzF1kCmP54EGijXfCv8qf2zlQYCnq2A9cDefzYn
# 7FMRDg1lgRqydntguQ2GVq3+KpesM/zTtKasyG/49Jisbnsj0YMZHF0fIkW/2dYV
# emnp9hp8mSysL73hNLkHOxm8stjCBTOy+9XGQOuSSrKxpyA1zof3x+5F1JRbtnBL
# Z/fwrSCMViWmG0uThImvbKMLMhEd6RYBDdBKqwAVhnWuKrYQMeD/1XEDssgmlsTl
# N9t1f6+KYK6dlhhCDXwBiqGemUwLhfenn1p2Jt2hyWoL+kpGPee7sMZ4jtg2rsXJ
# 3X0Ni3DsoYIUwjCCFL4GCisGAQQBgjcDAwExghSuMIIUqgYJKoZIhvcNAQcCoIIU
# mzCCFJcCAQMxDTALBglghkgBZQMEAgEwfwYLKoZIhvcNAQkQAQSgcARuMGwCAQEG
# DCsGAQQBgqkwAQMGATAxMA0GCWCGSAFlAwQCAQUABCCSUD84i2Ow1X9n8ceP3T4K
# RTHY7fS+57H28bI1QyUkxAIIJyShCNYjn4wYDzIwMjYxMjEwMTUxMDQxWjADAgEB
# AgYBomCBr6mgghGnMIIE8zCCAtugAwIBAgIQVEP4N71a7hgBhHK4XNqO4zANBgkq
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
# 9w0BCQMxDQYLKoZIhvcNAQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI2MTIxMDE1MTA0
# MVowKAYJKoZIhvcNAQk0MRswGTALBglghkgBZQMEAgGhCgYIKoZIzj0EAwIwLwYJ
# KoZIhvcNAQkEMSIEIHeCAOT97PkokZByBWmbBzT8aCoCA9jOPadtW++vXQSBMIHI
# BgsqhkiG9w0BCRACLzGBuDCBtTCBsjCBrwQgV0/qF6r6XnxqK5sIyZixc15FCzhz
# ykTmokygkw5j87AwgYowdqR0MHIxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhh
# czEQMA4GA1UEBwwHSG91c3RvbjERMA8GA1UECgwIU1NMIENvcnAxLjAsBgNVBAMM
# JVNTTC5jb20gVGltZXN0YW1waW5nIElzc3VpbmcgUlNBIENBIDICEFRD+De9Wu4Y
# AYRyuFzajuMwCgYIKoZIzj0EAwIERjBEAiB27iYigBKr+QBRT6s5D0sEF0DQSUkE
# Nf8zUMDJgQomKgIgRW6lF62gEuvW2G9XbQe76iQ2/LgzDSki+BIGPEqxM/I=
# SIG # End signature block
