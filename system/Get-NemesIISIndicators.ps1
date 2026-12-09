<#
.SYNOPSIS
	Get-NemesIISIndicators reports potential NemesIIS exploitation indicators as a Tanium sensor.
	# LICENSE #
	Copyright (C) 2026 - Brent Henderson - Build Break Automate LLC. - https://buildbreakautomate.com
	Need help with implementation? Contact me at https://buildbreakautomate.com/index.php/need-help/ for implementation / consulting services.
	Always happy to meet new people; add me on LinkedIn at https://www.linkedin.com/in/brentmhenderson/.
	This program is free software: you can redistribute it and/or modify it under the terms of the GNU Lesser General Public License as published 
	by the Free Software Foundation, either version 3 of the License, or any later version. This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
	You should have received a copy of the GNU Lesser General Public License along with this program. If not, see <http://www.gnu.org/licenses/>.
.DESCRIPTION
	Get-NemesIISIndicators inspects the Windows temporary directory for potential command output files and a possible GodPotato
	drop, then inspects configured IIS log directories for request patterns associated with the supplied NemesIIS indicators
	(originally attributed to CVE-2026-142748; the attribution has not been independently verified).
	Log files are streamed in descending modification time order to minimize memory consumption and prioritize recent evidence.
.PARAMETER LookbackDays
	Number of days of IIS log files to inspect. Defaults to 14 when unspecified. Valid range: 1-365.
	The cutoff applies to file modification times, not individual log entries or dropped files.
.OUTPUTS
	One or more rows of four tilde-delimited (~) columns, no header:
	  1  Type      - Indicator type, Scan Incomplete, Invalid Parameter, or None
	  2  Evidence  - File path or description of the collection failure
	  3  Hits      - Number of matching requests or files (1 per dropped file)
	  4  LastSeen  - Most recent matching timestamp, ISO 8601 UTC
	Columns with no determinable value return 'None'. At least one row is always returned, never [no results].
	None indicates no matches in the supported collection scope; it does not establish that the host is uncompromised.
.NOTES
	Version  : 1.0.0
	Platform : Windows with IIS (local W3C file logging)
	Host     : PowerShell 5.1, 32-bit SYSTEM context (Tanium client default)
	All output is ASCII. Non-ASCII characters in evidence are replaced with '?'.
	Sysnative is required when running under WOW64 to access the native IIS configuration.
	The 45-second runtime budget is cooperative; blocking filesystem calls can exceed it.
	The supplied indicator patterns are retained as provided and have not been independently validated.
#>

#Requires -Version 5.1

param([string]$LookbackDays = '||LookbackDays||')

##*=============================================
##* Begin: Variable Initialization
##*=============================================

## Variables: Preference settings

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

## Variables: Sensor constants

$D                   = '~'
$NONE                = 'None'
$DEFAULT_LOOKBACK    = 14
$MAX_LOOKBACK        = 365
$MAX_RUNTIME         = 45
$MAX_DROPPED_FILES   = 20
$MAX_EVIDENCE_LENGTH = 500
$CHECK_INTERVAL      = 1024
$REGEX_TIMEOUT       = 250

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
    } elseif (Test-Path -LiteralPath (Join-Path $nativeDir 'inetsrv') -PathType Container -ErrorAction Stop) {
        Add-SensorRow -Type 'Scan Incomplete' -Evidence "IIS configuration not found: $configPath"
    }
} catch {
    Add-SensorRow -Type 'Scan Incomplete' -Evidence "IIS configuration inspection: $($_.Exception.Message)"
}

##*=============================================
##* End: IIS Configuration Discovery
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
                continue
            }

            if ($line[0] -eq '#' -or $line.Length -lt 20) { continue }

            $isExploit   = $rxExploit.IsMatch($line)
            $isReadback  = $rxReadback.IsMatch($line)
            if (-not ($isExploit -or $isReadback)) { continue }

            $stamp = Get-IISLogTimestamp -Line $line -DateIndex $dateIndex -TimeIndex $timeIndex

            if ($isExploit) {
                $xHits++
                if ($stamp -is [datetime] -and ($null -eq $xLast -or $stamp -gt $xLast)) { $xLast = $stamp }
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
        Add-SensorRow -Type 'IIS Log Exploit Request' -Evidence $f.FullName -Hits ($xHits.ToString($culture)) -LastSeen (Get-IsoUtc $xLast)
    }

    if ($rHits) {
        Add-SensorRow -Type 'IIS Log Output Read-Back' -Evidence $f.FullName -Hits ($rHits.ToString($culture)) -LastSeen (Get-IsoUtc $rLast)
    }

    if ($timedOut) { break }
}

##*=============================================
##* End: IIS Log Inspection
##*=============================================

##*=============================================
##* Begin: Sensor Output
##*=============================================

# Preserve partial findings if the runtime budget was exhausted. Never emit a clean sentinel after a known collection failure.

if ($timedOut -or $timer.Elapsed.TotalSeconds -ge $MAX_RUNTIME) {
    Add-SensorRow -Type 'Scan Incomplete' -Evidence "Runtime budget of $MAX_RUNTIME seconds reached. Reduce LookbackDays or execute as a package."
}

$timer.Stop()

if ($rows.Count -eq 0) {
    $row = @($NONE, $NONE, $NONE, $NONE)
    Write-Output ($row -join $D)
} else {
    foreach ($row in $rows) { Write-Output $row }
}

##*=============================================
##* End: Sensor Output
##*=============================================

# SIG # Begin signature block
# MIIrSQYJKoZIhvcNAQcCoIIrOjCCKzYCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCgyDTsa8h5Bd+M
# xN/ECeFLO4Us+MVAgFecC/WIGjMHgqCCEu4wggXdMIIDxaADAgECAgh7LJvTFoAy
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
# IgQgSM2cxcbu17N1APKZANpLVsx6dIUrbikTxJ/55KX5dgcwDQYJKoZIhvcNAQEL
# BQAEggGAkrORB6fmsNJt/KE8kRJVbl7wxzXUXpxGhjlelDA7DaaZsULOuvwAO+k/
# y5YxP7kLvATVMi3tYcWNDMP6+4av7VXeQDYoa8HCIUU5s15EAy7bCUJkcUV2gd+b
# pbOyC6fLUFSiJfYWQ2uMd+GQFrf/i3X2ISw5NLKM1tIeY2q6LeCWCblcW4/q3xD5
# 1KQSBDfBY5T4w6B0zeP3zgnKOWw8+Z7eo98AskJA6uiIBNohV32h2SnEjZq7k3uP
# IcP/NInj18RkZnJTprX3gfUJOjPnUV26kbKtN+VBtXQiVmDm5IdeCO0n1AuzXxvN
# QRv5HxB1yZ2j6sBUI6aig3wCOIuW0QfI49w12adFAqBOaeUvxyxXSoTPtreH8FfP
# KsJn9bmqDkzVeWQ1kgH3/pI6s/ukN+V97VDLrRHh9veOYLoUToxZR0Z3H6YcF8pr
# 7WGjuDxjfEVt3lTfR6Aa72yWProBV7i6EuuOWl5fx9VSFgQO7ai2ply4umVFP6eu
# fuxYFuhvoYIUwzCCFL8GCisGAQQBgjcDAwExghSvMIIUqwYJKoZIhvcNAQcCoIIU
# nDCCFJgCAQMxDTALBglghkgBZQMEAgEwfwYLKoZIhvcNAQkQAQSgcARuMGwCAQEG
# DCsGAQQBgqkwAQMGATAxMA0GCWCGSAFlAwQCAQUABCBhCIs9ydHCSrfxUhiBVvRB
# GyE31WzfEULV/ENO+bM5fAIIQMQ82PtnUrMYDzIwMjYxMjA5MTgwMDA3WjADAgEB
# AgYBolv2cWGgghGnMIIE8zCCAtugAwIBAgIQVEP4N71a7hgBhHK4XNqO4zANBgkq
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
# 9w0BCQMxDQYLKoZIhvcNAQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI2MTIwOTE4MDAw
# N1owKAYJKoZIhvcNAQk0MRswGTALBglghkgBZQMEAgGhCgYIKoZIzj0EAwIwLwYJ
# KoZIhvcNAQkEMSIEILhCwtW055YikVMTJUO+FiD62REeyHqe7Vsgczf1ZYqoMIHI
# BgsqhkiG9w0BCRACLzGBuDCBtTCBsjCBrwQgV0/qF6r6XnxqK5sIyZixc15FCzhz
# ykTmokygkw5j87AwgYowdqR0MHIxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhh
# czEQMA4GA1UEBwwHSG91c3RvbjERMA8GA1UECgwIU1NMIENvcnAxLjAsBgNVBAMM
# JVNTTC5jb20gVGltZXN0YW1waW5nIElzc3VpbmcgUlNBIENBIDICEFRD+De9Wu4Y
# AYRyuFzajuMwCgYIKoZIzj0EAwIERzBFAiAefVnFs4xA/hYzNSQadik2jFPeah4i
# NRBC7HKpblcP3gIhAPBkVAdNaNj+dKlCfiKRGUmxEnpw6ox0WJG5mlU32Vkq
# SIG # End signature block
