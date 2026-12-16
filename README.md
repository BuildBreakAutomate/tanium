<a href="https://buildbreakautomate.com">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/header-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/header-light.svg">
    <img alt="Build Break Automate / tanium. Sensors, packages, and PowerShell." src=".github/assets/header-dark.svg" width="100%">
  </picture>
</a>

PowerShell scripts, sensors, and tooling developed during real Tanium implementations and run-and-maintain engagements. The focus is on solving practical problems that surface in enterprise environments.

[Website](https://buildbreakautomate.com) · [Insights](https://buildbreakautomate.com/insights/) · [Custom Solutions](https://buildbreakautomate.com/services/custom-solutions/) · [Schedule a Discovery Call](https://buildbreakautomate.com/contact/)

## What's Here

| Folder | Typical Problems | Write-Up |
|---|---|---|
| [`security/iis-nemesiis-threat-hunting`](security/iis-nemesiis-threat-hunting) | Patching IIS is not proof it was never exploited. Core packages hunt for NemesIIS exposure, IIS2Bleed indicators, machine key configuration, and web root anomalies, and `Get-IISThreatHuntResults` reports the conclusions as a sensor. | [Beyond the Patch](https://buildbreakautomate.com/insights/beyond-the-patch-hunting-for-nemesiis-and-iis2bleed-with-tanium/) |
| [`system/Get-UptimeDetails.ps1`](system/Get-UptimeDetails.ps1) | Reboot compliance that trusts an uptime Fast Startup never reset. Reconciles three uptime sources and reports boot type and the last true cold boot. | [A Brief History of (Up)Time](https://buildbreakautomate.com/insights/a-brief-history-of-uptime/) |
| [`system/New-EventLogQuery.ps1`](system/New-EventLogQuery.ps1) | An issue that needs Windows event log sleuthing on every endpoint, not one at a time. A sensor with flexible filtering. | [Investigating Windows Events at Scale](https://buildbreakautomate.com/insights/investigating-windows-events-at-scale/) |
| [`provision/Get-ProvisionCacheStatus.ps1`](provision/Get-ProvisionCacheStatus.ps1) | Browsing endpoint folders to see whether Provision OS bundles downloaded. Returns the status of each bundle file in the cache. | [Gathering Provision Cache Status](https://buildbreakautomate.com/insights/gathering-tanium-provision-cache-status-with-a-sensor/) |
| [`system/Get-NemesIISIndicators.ps1`](system/Get-NemesIISIndicators.ps1), [`system/Invoke-NemesIISScan.ps1`](system/Invoke-NemesIISScan.ps1) | Earlier versions (1.0.0) of the NemesIIS sensor and scan. The threat hunt suite above carries the current ones. | |

## Using These

Each script carries comment-based help (`Get-Help .\<script>.ps1 -Full`). Test in a lab or a small computer group before targeting production, and check the sensor's timeout and the package's command line against your Tanium version.

## Need Something That Isn't Here?

Sensors, packages, and automation for endpoint problems that do not fit neatly into an off-the-shelf workflow are what [Build Break Automate](https://buildbreakautomate.com/services/custom-solutions/) does. [Schedule a Discovery Call](https://buildbreakautomate.com/contact/).

## License

[MIT](LICENSE)
