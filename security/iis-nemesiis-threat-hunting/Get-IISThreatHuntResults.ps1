<#
.SYNOPSIS
	Get-IISThreatHuntResults reports the conclusions and evidence of the IIS Threat Hunt Core packages as a Tanium sensor.
	# LICENSE #
	Copyright (C) 2026 - Brent Henderson - Build Break Automate LLC. - https://buildbreakautomate.com
	Need help with implementation? Contact me at https://buildbreakautomate.com/index.php/need-help/ for implementation / consulting services.
	Always happy to meet new people; add me on LinkedIn at https://www.linkedin.com/in/brentmhenderson/.
	This program is free software: you can redistribute it and/or modify it under the terms of the GNU Lesser General Public License as published
	by the Free Software Foundation, either version 3 of the License, or any later version. This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
	You should have received a copy of the GNU Lesser General Public License along with this program. If not, see <http://www.gnu.org/licenses/>.
.DESCRIPTION
	Reads the current fixed conclusion artifacts published by the five IIS Threat Hunt Core packages. Returns package state, recommended action,
	completion time and individual evidence rows. Supports both FinishedUTC / Hits and WrittenUTC / Value artifact formats.
	Does not execute the collectors, read timestamped summaries, modify artifacts, or access the network.
.OUTPUTS
	One or more rows of eight tilde-delimited (~) columns, no header:
	  1  Check        - IIS Threat Hunt collector name
	  2  Status       - Package conclusion, Not Run, Artifact Error, Artifact Conflict, or Artifact Incomplete
	  3  Action       - Recommended operator action
	  4  FinishedUTC  - Collection completion timestamp, ISO 8601 UTC, or None
	  5  Type         - Finding, inventory, or reader diagnostic type
	  6  Evidence     - Evidence path or description
	  7  Value        - Collector-specific count, version, file size, or configuration metadata
	  8  LastSeen     - Original evidence timestamp, or None
	Columns with no determinable value return 'None'. At least one row is returned per collector, never [no results].
.NOTES
	Version  : 1.0.0
	Platform : Windows
	Host     : PowerShell 5.1, 32-bit SYSTEM context (Tanium client default)
	Encoding : ASCII, no BOM. Non-ASCII characters in output are replaced with '?'.
	Artifact : C:\ProgramData\brk\artifacts
	No Sysnative calls required; the artifact directory is outside redirected system directories.
	No parameters are required. The sensor is read-only and assumes administrator-controlled artifact directory ACLs.
	Returns up to 25 evidence rows per collector, plus reader diagnostics. Truncation does not change the stored package conclusion.
	Not Run indicates no recognized current artifact was observed; it is not a negative finding.
	Stored conclusions are not independently validated by this sensor. Review FinishedUTC for freshness.
#>

#Requires -Version 5.1

##*=============================================
##* Begin: Variable Initialization
##*=============================================

## Variables: Preference settings

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

## Variables: Sensor constants

$SensorVersion       = '1.0.0'
$D                   = '~'
$NONE                = 'None'
$ARTIFACT_ROOT       = 'C:\ProgramData\brk\artifacts'
$MAX_ROWS            = 25
$MAX_LINES           = 2000
$MAX_FILE_BYTES      = 4MB
$MAX_EVIDENCE_LENGTH = 500

## Variables: Collection settings

$culture = [System.Globalization.CultureInfo]::InvariantCulture
$rows    = New-Object 'System.Collections.Generic.List[string]'

## Variables: Collector definitions

# Exact state lists are used to prevent overlapping prefixes from matching another collector.
$checks = @(
    @{ Prefix = 'nemesiis-exposure'; Name = 'NemesIIS Exposure'; States = @('below-fixed-build-incomplete','below-fixed-build','fixed-build-observed','review','incomplete','not-applicable','error','in-progress') }
    @{ Prefix = 'nemesiis';          Name = 'NemesIIS Scan';     States = @('indicators-found-incomplete','indicators-found','no-indicators','incomplete','not-applicable','error','in-progress') }
    @{ Prefix = 'iis2bleed';         Name = 'IIS2Bleed';         States = @('findings-incomplete','findings','below-fixed-build-incomplete','below-fixed-build','review','no-indicators','incomplete','not-applicable','error','in-progress') }
    @{ Prefix = 'iis-webroot';       Name = 'IIS Web Root';      States = @('recent-changes-incomplete','recent-changes','no-recent-changes','incomplete','not-applicable','error','in-progress') }
    @{ Prefix = 'iis-machinekey';    Name = 'IIS Machine Key';   States = @('explicit-keys-incomplete','explicit-keys','no-explicit-keys','incomplete','not-applicable','error','in-progress') }
)

## Variables: Recommended actions

$actions = @{
    'indicators-found'             = 'Escalate: possible compromise'
    'indicators-found-incomplete'  = 'Escalate and complete collection'
    'findings'                     = 'Investigate suspicious log activity and patch state'
    'findings-incomplete'          = 'Investigate log activity and complete collection'
    'below-fixed-build'            = 'Verify exposure and patch'
    'below-fixed-build-incomplete' = 'Verify exposure, patch and complete collection'
    'recent-changes'               = 'Confirm changes were planned'
    'recent-changes-incomplete'    = 'Review changes and complete collection'
    'explicit-keys'                = 'Review key configuration; rotate if compromised'
    'explicit-keys-incomplete'     = 'Review key configuration and complete collection'
    'review'                       = 'Manual review'
    'incomplete'                   = 'Re-run or inspect locally; coverage incomplete'
    'error'                        = 'Inspect package error and re-run'
    'in-progress'                  = 'Check action status; re-run if interrupted'
    'not-applicable'               = $NONE
    'no-indicators'                = $NONE
    'fixed-build-observed'         = $NONE
    'no-recent-changes'            = $NONE
    'no-explicit-keys'             = $NONE
    'Not Run'                      = 'Run IIS Threat Hunt'
    'Artifact Error'               = 'Inspect artifact access or format and re-run'
    'Artifact Conflict'            = 'Check action status and reconcile competing artifacts'
    'Artifact Incomplete'          = 'Retrieve artifact or re-run; reader coverage incomplete'
}

##*=============================================
##* End: Variable Initialization
##*=============================================

##*=============================================
##* Begin: Function Declarations
##*=============================================

# Begin Region : Format-SensorValue
function Format-SensorValue {
    <#
    .Synopsis
        Normalizes a value for ASCII, tilde-delimited sensor output.
    .Description
        Replaces delimiters, control characters and non-ASCII characters. Limits output length and returns 'None' for empty values.
    .Example
        PS C:\> Format-SensorValue -Value 'IIS~Evidence'
        IIS Evidence
    #>
    param([string]$Value, [int]$MaximumLength = $MAX_EVIDENCE_LENGTH)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $NONE }
    $Value = ($Value -replace '[~\r\n\t]+', ' ' -replace '[^\x20-\x7E]', '?').Trim()
    if ([string]::IsNullOrWhiteSpace($Value)) { return $NONE }
    if ($Value.Length -gt $MaximumLength) { $Value = $Value.Substring(0, $MaximumLength - 3) + '...' }
    return $Value
}
# End Region : Format-SensorValue

# Begin Region : Get-IsoUtc
function Get-IsoUtc {
    <#
    .Synopsis
        Normalizes an artifact timestamp to ISO 8601 UTC.
    .Description
        Supports round-trip timestamps emitted by both package generations. Invalid or unavailable values return 'None'.
    .Example
        PS C:\> Get-IsoUtc '2026-12-10T08:15:00.0000000Z'
        2026-12-10T08:15:00Z
    #>
    param([string]$Value)
    $timestamp = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse($Value, $culture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$timestamp)) {
        return $timestamp.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss'Z'", $culture)
    }
    return $NONE
}
# End Region : Get-IsoUtc

# Begin Region : Add-SensorRow
function Add-SensorRow {
    <#
    .Synopsis
        Appends an eight-column result to the sensor output collection.
    .Description
        Applies the standard delimiter, ASCII sanitization and missing-value handling. Does not write intermediate output.
    .Example
        PS C:\> Add-SensorRow -Check 'NemesIIS Scan' -Status 'Not Run'
    #>
    param(
        [string]$Check,
        [string]$Status,
        [string]$FinishedUTC = $NONE,
        [string]$Type        = $NONE,
        [string]$Evidence    = $NONE,
        [string]$Value       = $NONE,
        [string]$LastSeen    = $NONE
    )
    $row = @(
        (Format-SensorValue $Check 60)
        (Format-SensorValue $Status 60)
        (Format-SensorValue $actions[$Status] 100)
        (Format-SensorValue $FinishedUTC 40)
        (Format-SensorValue $Type 80)
        (Format-SensorValue $Evidence)
        (Format-SensorValue $Value 250)
        (Format-SensorValue $LastSeen 40)
    )
    $rows.Add(($row -join $D))
}
# End Region : Add-SensorRow

##*=============================================
##* End: Function Declarations
##*=============================================

##*=============================================
##* Begin: Artifact Discovery
##*=============================================

$files = @{}
$rootMissing = $false
$rootError   = $false

# Enumerate once. Do not recurse into summaries, and do not follow reparse points.
try {
    $dir = Get-Item -LiteralPath $ARTIFACT_ROOT -Force -ErrorAction Stop
    if (-not ($dir -is [System.IO.DirectoryInfo])) { throw 'Artifact root is not a directory.' }
    $ancestor = $dir
    while ($ancestor) {
        if ($ancestor.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'Artifact path contains a reparse point.' }
        $ancestor = $ancestor.Parent
    }
    foreach ($file in (Get-ChildItem -LiteralPath $ARTIFACT_ROOT -Filter '*.txt' -File -Force -ErrorAction Stop)) {
        $files[$file.Name] = $file
    }
} catch {
    if ($_.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound) { $rootMissing = $true }
    else { $rootError = $true }
}

##*=============================================
##* End: Artifact Discovery
##*=============================================

##*=============================================
##* Begin: Artifact Collection and Reconciliation
##*=============================================

foreach ($check in $checks) {
    if ($rootError) {
        Add-SensorRow -Check $check.Name -Status 'Artifact Error' -Type 'Artifact Read Error' -Evidence 'Cannot enumerate the BRK artifact directory'
        continue
    }
    if ($rootMissing) {
        Add-SensorRow -Check $check.Name -Status 'Not Run'
        continue
    }

    # Only recognized fixed filenames qualify. Ignore summary files, temporary files and unrelated artifacts.
    $candidates = @(foreach ($state in $check.States) {
        $name = '{0}-{1}.txt' -f $check.Prefix, $state
        if ($files.ContainsKey($name)) {
            [pscustomobject]@{ State = $state; File = $files[$name] }
        }
    })
    if ($candidates.Count -eq 0) {
        Add-SensorRow -Check $check.Name -Status 'Not Run'
        continue
    }

    $selected = $candidates | Sort-Object -Property @{ Expression = { $_.File.LastWriteTimeUtc }; Descending = $true }, @{ Expression = { $_.File.Name }; Descending = $false } | Select-Object -First 1
    $file     = $selected.File
    $state    = $selected.State
    $status   = $state
    $finished = $NONE
    $conflict = ($candidates.Count -gt 1)

    # A reader may see both terminal and in-progress artifacts during publication. Never silently choose a clean conclusion.
    if ($conflict) {
        $status = 'Artifact Conflict'
        $names  = @($candidates | ForEach-Object { $_.File.Name }) -join ', '
        Add-SensorRow -Check $check.Name -Status $status -Type 'Multiple Conclusion Artifacts' -Evidence $names -Value ([string]$candidates.Count)
    }

    try {
        if ($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'Conclusion artifact is a reparse point.' }
        if ($file.Length -gt $MAX_FILE_BYTES) { throw 'Conclusion artifact exceeds the reader size limit.' }
        # Read one extra line to detect the input cap without loading an unbounded file.
        $lines = @(Get-Content -LiteralPath $file.FullName -TotalCount ($MAX_LINES + 1) -ErrorAction Stop)
    } catch {
        Add-SensorRow -Check $check.Name -Status 'Artifact Error' -Type 'Artifact Read Error' -Evidence $file.Name
        continue
    }

    $lineLimit = ($lines.Count -gt $MAX_LINES)
    if ($lineLimit) { $lines = @($lines | Select-Object -First $MAX_LINES) }
    $metadata = @{}
    $header   = -1
    $invalid  = $false

    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^Type~Evidence~(?:Hits|Value)~Last\s?Seen$') { $header = $i; break }
        if ($lines[$i] -match '^(Conclusion|FinishedUTC|WrittenUTC)=(.*)$') {
            $key = $Matches[1]
            if ($metadata.ContainsKey($key)) { $invalid = $true }
            $metadata[$key] = $Matches[2]
        }
    }

    # Verify the embedded conclusion agrees with the filename before reporting any evidence.
    if ($invalid -or $header -lt 0 -or $metadata['Conclusion'] -ne $state) {
        Add-SensorRow -Check $check.Name -Status 'Artifact Error' -Type 'Invalid Artifact Format' -Evidence $file.Name
        continue
    }

    if ($state -ne 'in-progress') {
        $finished = Get-IsoUtc $metadata['FinishedUTC']
        if ($finished -eq $NONE) { $finished = Get-IsoUtc $metadata['WrittenUTC'] }
        if ($finished -eq $NONE) {
            $status = if ($conflict) { 'Artifact Conflict' } else { 'Artifact Incomplete' }
            Add-SensorRow -Check $check.Name -Status $status -Type 'Completion Time Unavailable' -Evidence $file.Name
        }
    }

    # Validate row width and retain a bounded set of evidence. Value is not necessarily a numeric hit count.
    $evidenceRows = New-Object 'System.Collections.Generic.List[object]'
    $validRows    = 0
    $invalidRows  = 0

    for ($i = $header + 1; $i -lt $lines.Count; $i++) {
        if ([string]::IsNullOrWhiteSpace($lines[$i])) { continue }
        $fields = $lines[$i] -split $D
        if ($fields.Count -ne 4 -or [string]::IsNullOrWhiteSpace($fields[0])) { $invalidRows++; continue }
        $validRows++
        if ($evidenceRows.Count -lt $MAX_ROWS) { $evidenceRows.Add($fields) }
    }

    if ($invalidRows -gt 0 -or ($validRows -eq 0 -and $state -ne 'in-progress')) {
        $status = if ($conflict) { 'Artifact Conflict' } else { 'Artifact Incomplete' }
        Add-SensorRow -Check $check.Name -Status $status -FinishedUTC $finished -Type 'Invalid Evidence Rows' -Evidence $file.Name -Value ([string]$invalidRows)
    }
    if ($lineLimit) {
        $status = if ($conflict) { 'Artifact Conflict' } else { 'Artifact Incomplete' }
        Add-SensorRow -Check $check.Name -Status $status -FinishedUTC $finished -Type 'Artifact Read Limit' -Evidence ('Read limited to {0} lines; retrieve the full artifact' -f $MAX_LINES)
    }

    # Preserve the selected original state as a diagnostic when the reader cannot endorse the artifact unambiguously.
    if ($status -ne $state) {
        Add-SensorRow -Check $check.Name -Status $status -FinishedUTC $finished -Type 'Stored Conclusion' -Evidence $file.Name -Value $state
    }

    if ($evidenceRows.Count -eq 0) {
        if ($status -eq $state) { Add-SensorRow -Check $check.Name -Status $status -FinishedUTC $finished }
    } else {
        foreach ($fields in $evidenceRows) {
            Add-SensorRow -Check $check.Name -Status $status -FinishedUTC $finished -Type $fields[0] -Evidence $fields[1] -Value $fields[2] -LastSeen $fields[3]
        }
    }
    if ($validRows -gt $MAX_ROWS) {
        $omitted = $validRows - $MAX_ROWS
        $detail  = if ($lineLimit) { 'At least {0} additional rows; retrieve {1}' -f $omitted, $file.Name } else { '{0} additional rows; retrieve {1}' -f $omitted, $file.Name }
        Add-SensorRow -Check $check.Name -Status $status -FinishedUTC $finished -Type 'Rows Truncated' -Evidence $detail -Value ([string]$omitted)
    }
}

##*=============================================
##* End: Artifact Collection and Reconciliation
##*=============================================

##*=============================================
##* Begin: Sensor Output
##*=============================================

Write-Output $rows

##*=============================================
##* End: Sensor Output
##*=============================================

# SIG # Begin signature block
# MIIrSQYJKoZIhvcNAQcCoIIrOjCCKzYCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBFK+VOuH5nkFQ3
# 0Y//HwqXspRyHSyWp+uVSg8FA4TJ6qCCEu4wggXdMIIDxaADAgECAgh7LJvTFoAy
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
# Vo1fLeU+VZOKyjo4duiuFlqmaRhi5Pl2MYIXsTCCF60CAQEwgYwweDELMAkGA1UE
# BhMCVVMxDjAMBgNVBAgMBVRleGFzMRAwDgYDVQQHDAdIb3VzdG9uMREwDwYDVQQK
# DAhTU0wgQ29ycDE0MDIGA1UEAwwrU1NMLmNvbSBDb2RlIFNpZ25pbmcgSW50ZXJt
# ZWRpYXRlIENBIFJTQSBSMQIQE/QoR5e8tw4r7tJIlQ3HIzANBglghkgBZQMEAgEF
# AKCBrzAUBgorBgEEAYI3AgEMMQYwBKECgAAwGQYJKoZIhvcNAQkDMQwGCisGAQQB
# gjcCAQQwHAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLQYJKoZIhvcNAQk0
# MSAwHjANBglghkgBZQMEAgEFAKENBgkqhkiG9w0BAQsFADAvBgkqhkiG9w0BCQQx
# IgQgZApXta2R05uN64oxmbjLxHxeN+PLo1vPNxQSCQO3SpQwDQYJKoZIhvcNAQEL
# BQAEggGAjE5NlIwoTs4fm4hBYsWx6yGCmpZ5bdINtBk/LGdx/vhypwFrbg/SNJgY
# asR7ZKeiCUkSLwBXorQuKp5dDQYFJm5tFgdALLwkrQZBA1+SpJEBkEiQ3h6+vKT3
# x16QRXGF+jntToBfs5xW+E2NBOR6yM9MHrhFgZMteLqY8eGaWwb7sQHiQQNUlMEJ
# Jak8jJFknqDSTFv5obfiiIaGHl+njAVDPwbYZKH8QOvBbkHCszKiZH2KdZiKHV2c
# hvo4ZfM4jfysvq2lKHxhULpaAngYj2zTiUfF86Lqvql0TR76yQE6FU/LuJIG0hi+
# KZkQb6EDqkBv6Qqwr2318ZY7hBMosp8Pm1ev2yeppJHKeIWao93MXMqi/O160mPG
# YbkZTMITeaQ2CuRkFOVccD/pnB7zabvyoIYkU4RL+36VamVV7dxD775l8CyxrQjQ
# dSnCJngnP7mW1yDCGCSp5CK7poqErUB8pvAH27HpB38+OkoUjYLldDZzNg6EHTmJ
# cmuCOo59oYIUwzCCFL8GCisGAQQBgjcDAwExghSvMIIUqwYJKoZIhvcNAQcCoIIU
# nDCCFJgCAQMxDTALBglghkgBZQMEAgEwfwYLKoZIhvcNAQkQAQSgcARuMGwCAQEG
# DCsGAQQBgqkwAQMGATAxMA0GCWCGSAFlAwQCAQUABCCKIVUCMmGQfzsqkdtCLhGj
# 4bL1Gzc4LgXrywACip+YngIIUQXf5jQYP4cYDzIwMjYxMjEwMTgwODM3WjADAgEB
# AgYBomEklF2gghGnMIIE8zCCAtugAwIBAgIQVEP4N71a7hgBhHK4XNqO4zANBgkq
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
# +/m8GEKW5Ojw/HY+kLvVwzSPOzGCAlYwggJSAgEBMIGGMHIxCzAJBgNVBAYTAlVT
# MQ4wDAYDVQQIDAVUZXhhczEQMA4GA1UEBwwHSG91c3RvbjERMA8GA1UECgwIU1NM
# IENvcnAxLjAsBgNVBAMMJVNTTC5jb20gVGltZXN0YW1waW5nIElzc3VpbmcgUlNB
# IENBIDICEFRD+De9Wu4YAYRyuFzajuMwCwYJYIZIAWUDBAIBoIIBYDAaBgkqhkiG
# 9w0BCQMxDQYLKoZIhvcNAQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI2MTIxMDE4MDgz
# N1owKAYJKoZIhvcNAQk0MRswGTALBglghkgBZQMEAgGhCgYIKoZIzj0EAwIwLwYJ
# KoZIhvcNAQkEMSIEIM1WxmVvlAPztCQUC2BmrdbeTx8DlnlPO5fCEOK3Wvl4MIHI
# BgsqhkiG9w0BCRACLzGBuDCBtTCBsjCBrwQgV0/qF6r6XnxqK5sIyZixc15FCzhz
# ykTmokygkw5j87AwgYowdqR0MHIxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhh
# czEQMA4GA1UEBwwHSG91c3RvbjERMA8GA1UECgwIU1NMIENvcnAxLjAsBgNVBAMM
# JVNTTC5jb20gVGltZXN0YW1waW5nIElzc3VpbmcgUlNBIENBIDICEFRD+De9Wu4Y
# AYRyuFzajuMwCgYIKoZIzj0EAwIERzBFAiEAgK5ypwWhIA9DunwukOKSZDv1Rm26
# vXCMsQehrjg+nXACIEvOZq/Mp1ljTUwRqLn2fwsBVJmdxFJMl4a6kTdloOu+
# SIG # End signature block
