#requires -Version 5.0
<#
.SYNOPSIS
    IIScream checks local Windows servicing and retained evidence for the December 2026 IIS advisories.
.DESCRIPTION
    Run on each Windows client or server using native PowerShell (64-bit on a 64-bit OS).
    An elevated shell gives
    better access to servicing inventory, IIS configuration, HTTPERR and Security events.
    Reads local inventory and logs. A configured log share can be read under your identity.
    The embedded KB catalog is an offline snapshot of Microsoft's December 2026 release.
    Saves a standalone HTML report, with optional JSON. To change the defaults for all
    runs, edit the report parameters in the marked parameter block below.
.NOTES
    Prepared with AI assistance. Copyright (c) 2026 shaarkys. MIT License.
    Provided as is, without warranty. See https://github.com/shaarkys/iiscream/blob/main/LICENSE
.PARAMETER Days
    Number of 24-hour periods ending at EndTime to examine. Defaults to 14.
.PARAMETER EndTime
    End of the scan window. Supply an explicit UTC offset for historical investigations.
.PARAMETER StartTime
    Inclusive start of the log window. Use an explicit UTC offset. Choose one of Days, StartTime or AllRetained.
.PARAMETER AllRetained
    Examine all available supported records before EndTime, with no lower date bound.
.PARAMETER LogPath
    One or more literal directories to use in place of the discovered paths.
    In interactive mode you can also accept or replace these paths before scanning.
.PARAMETER NonInteractive
    Accept the proposed directories without prompting. Suitable for scheduled collection.
.PARAMETER PassThru
    Also return the structured assessment and saved report paths to the pipeline.
.PARAMETER ReportDirectory
    Base output directory. Defaults to Reports beside the script.
.PARAMETER HtmlPath
    HTML filename in ReportDirectory, or an absolute .html path. The default name includes host and UTC report time.
.PARAMETER Json
    Also save the structured assessment as UTF-8 JSON.
.PARAMETER JsonPath
    JSON filename in ReportDirectory, or an absolute .json path. Supplying this also enables JSON.
.PARAMETER OverwriteReports
    Replace existing report files at the selected output paths.
.PARAMETER CheckRestart
    Inspect only the host's restart indicators. Return their status, registry locations, and explanations without scanning logs or writing reports.
.EXAMPLE
    .\Invoke-IIScream.ps1
.EXAMPLE
    .\Invoke-IIScream.ps1 -Days 30 -LogPath 'D:\IIS Logs','E:\HTTPERR'
.EXAMPLE
    .\Invoke-IIScream.ps1 -NonInteractive -Json -ReportDirectory 'D:\Security Reports'
.EXAMPLE
    .\Invoke-IIScream.ps1 -HtmlPath 'D:\Reports\iis.html' -JsonPath 'D:\Evidence\iis.json' -OverwriteReports
.LINK
    https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec
.LINK
    https://www.cert.europa.eu/publications/security-advisories/2026-024
#>
[CmdletBinding()]
param(
    [ValidateRange(1,3650)][int]$Days = 14,
    [datetimeoffset]$EndTime = [datetimeoffset]::UtcNow,
    [switch]$NonInteractive,
    [switch]$PassThru,

    # Editable path and report defaults. Empty LogPath uses autodiscovery.
    # Command-line values override these on each run.
    [string[]]$LogPath = @(),
    [string]$ReportDirectory = '',
    [string]$HtmlPath = '',
    [switch]$Json = $false,
    [string]$JsonPath = '',
    [switch]$OverwriteReports,
    [switch]$CheckRestart,
    [datetimeoffset]$StartTime,
    [switch]$AllRetained
)

#region Microsoft patch catalog
function Get-IisEmbeddedCatalog {
    $jsonCatalog = @'
{
  "schema": 1,
  "snapshot": "2026-12-10T08:00:00Z",
  "source": "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec",
  "frameworkSource": "https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update",
  "advisories": {"http": "CVE-2026-145705", "iis": "CVE-2026-105519", "framework": "CVE-2026-142748"},
  "windows": [
    {
      "build": 14393,
      "name": "Windows 10 1607",
      "kind": "Client",
      "architectures": ["x86", "x64"],
      "httpOutsideAffectedList": true,
      "http": [],
      "iis": [
        {"kb": "KB5143581", "fixed": "10.0.14393.9784", "channel": "Windows cumulative update", "restart": true, "architectures": ["x86", "x64"]}
      ],
      "framework": [
        {"kb": "KB5134786", "architectures": ["x86", "x64"], "versions4": ["4.6.2", "4.7", "4.7.1", "4.7.2"], "fixed35": "2.0.50727.8990", "fixed4": "4.7.4152.0", "manifest": "https://download.microsoft.com/download/3f0e1299-b791-4b8c-a8fc-d24038551d5a/5134786.csv", "windowsReplacement": "KB5143581", "replacementManifest": "https://download.microsoft.com/download/2609289b-6928-4b0b-adc3-82c81c90b542/5143581.csv"},
        {"kb": "KB5137295", "architectures": ["x86", "x64"], "versions4": ["4.8"], "fixed35": null, "fixed4": "4.8.4813.0", "manifest": "https://download.microsoft.com/download/3cfba4bf-ba2f-460c-9a13-737c6a7ea436/5137295.csv"}
      ]
    },
    {
      "build": 14393,
      "name": "Windows Server 2016",
      "kind": "Server",
      "architectures": ["x64"],
      "httpOutsideAffectedList": true,
      "http": [],
      "iis": [
        {"kb": "KB5143581", "fixed": "10.0.14393.9784", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64"]}
      ],
      "framework": [
        {"kb": "KB5134786", "architectures": ["x64"], "versions4": ["4.6.2", "4.7", "4.7.1", "4.7.2"], "fixed35": "2.0.50727.8990", "fixed4": "4.7.4152.0", "manifest": "https://download.microsoft.com/download/3f0e1299-b791-4b8c-a8fc-d24038551d5a/5134786.csv", "windowsReplacement": "KB5143581", "replacementManifest": "https://download.microsoft.com/download/2609289b-6928-4b0b-adc3-82c81c90b542/5143581.csv"},
        {"kb": "KB5137295", "architectures": ["x64"], "versions4": ["4.8"], "fixed35": null, "fixed4": "4.8.4813.0", "manifest": "https://download.microsoft.com/download/3cfba4bf-ba2f-460c-9a13-737c6a7ea436/5137295.csv"}
      ]
    },
    {
      "build": 17763,
      "name": "Windows 10 1809",
      "kind": "Client",
      "architectures": ["x86", "x64"],
      "http": [
        {"kb": "KB5134640", "fixed": "10.0.17763.9623", "channel": "Windows cumulative update", "restart": true, "architectures": ["x86", "x64"]}
      ],
      "iis": [
        {"kb": "KB5143582", "fixed": "10.0.17763.9625", "channel": "Windows cumulative update", "restart": true, "architectures": ["x86", "x64"]}
      ],
      "frameworkOfferingKB": "KB5139772",
      "framework": [
        {"kb": "KB5137290", "architectures": ["x86", "x64"], "versions4": ["4.7.2"], "fixed35": "2.0.50727.9077", "fixed4": "4.7.4152.0", "manifest": "https://download.microsoft.com/download/3cfba4bf-ba2f-460c-9a13-737c6a7ea436/5137290.csv"},
        {"kb": "KB5137289", "architectures": ["x86", "x64"], "versions4": ["4.8"], "fixed35": "2.0.50727.9077", "fixed4": "4.8.4813.0", "manifest": "https://download.microsoft.com/download/3cfba4bf-ba2f-460c-9a13-737c6a7ea436/5137289.csv"}
      ]
    },
    {
      "build": 17763,
      "name": "Windows Server 2019",
      "kind": "Server",
      "architectures": ["x64"],
      "http": [
        {"kb": "KB5134640", "fixed": "10.0.17763.9623", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64"]}
      ],
      "iis": [
        {"kb": "KB5143582", "fixed": "10.0.17763.9625", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64"]}
      ],
      "frameworkOfferingKB": "KB5139772",
      "framework": [
        {"kb": "KB5137290", "architectures": ["x64"], "versions4": ["4.6.2", "4.7", "4.7.1", "4.7.2"], "fixed35": "2.0.50727.9077", "fixed4": "4.7.4152.0", "manifest": "https://download.microsoft.com/download/3cfba4bf-ba2f-460c-9a13-737c6a7ea436/5137290.csv"},
        {"kb": "KB5137289", "architectures": ["x64"], "versions4": ["4.8"], "fixed35": "2.0.50727.9077", "fixed4": "4.8.4813.0", "manifest": "https://download.microsoft.com/download/3cfba4bf-ba2f-460c-9a13-737c6a7ea436/5137289.csv"}
      ]
    },
    {
      "build": 19044,
      "name": "Windows 10 21H2",
      "kind": "Client",
      "architectures": ["x86", "x64", "arm64"],
      "http": [
        {"kb": "KB5134642", "fixed": "10.0.19044.7940", "channel": "Windows cumulative update", "restart": true, "architectures": ["x86", "x64", "arm64"]}
      ],
      "iis": [
        {"kb": "KB5143583", "fixed": "10.0.19044.7943", "channel": "Windows cumulative update", "restart": true, "architectures": ["x86", "x64", "arm64"]}
      ],
      "frameworkOfferingKB": "KB5139806",
      "framework": [
        {"kb": "KB5137288", "architectures": ["x86", "x64", "arm64"], "versions4": ["4.8"], "fixed35": "2.0.50727.9192", "fixed4": "4.8.4813.0", "manifest": "https://download.microsoft.com/download/3cfba4bf-ba2f-460c-9a13-737c6a7ea436/5137288.csv"},
        {"kb": "KB5137285", "architectures": ["x86", "x64"], "versions4": ["4.8.1"], "fixed35": "2.0.50727.9192", "fixed4": "4.8.9366.0", "manifest": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137285.csv"}
      ]
    },
    {
      "build": 19045,
      "name": "Windows 10 22H2",
      "kind": "Client",
      "architectures": ["x86", "x64", "arm64"],
      "http": [
        {"kb": "KB5134642", "fixed": "10.0.19045.7940", "channel": "Windows cumulative update", "restart": true, "architectures": ["x86", "x64", "arm64"]}
      ],
      "iis": [
        {"kb": "KB5143583", "fixed": "10.0.19045.7943", "channel": "Windows cumulative update", "restart": true, "architectures": ["x86", "x64", "arm64"]}
      ],
      "frameworkOfferingKB": "KB5139773",
      "framework": [
        {"kb": "KB5137288", "architectures": ["x86", "x64", "arm64"], "versions4": ["4.8"], "fixed35": "2.0.50727.9192", "fixed4": "4.8.4813.0", "manifest": "https://download.microsoft.com/download/3cfba4bf-ba2f-460c-9a13-737c6a7ea436/5137288.csv"},
        {"kb": "KB5137285", "architectures": ["x86", "x64"], "versions4": ["4.8.1"], "fixed35": "2.0.50727.9192", "fixed4": "4.8.9366.0", "manifest": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137285.csv"}
      ]
    },
    {
      "build": 20348,
      "name": "Windows Server 2022",
      "kind": "Server",
      "architectures": ["x64"],
      "http": [
        {"kb": "KB5133464", "fixed": "10.0.20348.6016", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64"]}
      ],
      "iis": [
        {"kb": "KB5143584", "fixed": "10.0.20348.6019", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64"]}
      ],
      "frameworkOfferingKB": "KB5139776",
      "framework": [
        {"kb": "KB5137287", "architectures": ["x64"], "versions4": ["4.8"], "fixed35": "2.0.50727.9192", "fixed4": "4.8.4813.0", "manifest": "https://download.microsoft.com/download/3cfba4bf-ba2f-460c-9a13-737c6a7ea436/5137287.csv"},
        {"kb": "KB5137284", "architectures": ["x64"], "versions4": ["4.8.1"], "fixed35": "2.0.50727.9192", "fixed4": "4.8.9366.0", "manifest": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137284.csv"}
      ]
    },
    {
      "build": 26100,
      "name": "Windows 11 24H2",
      "kind": "Client",
      "architectures": ["x64", "arm64"],
      "http": [
        {"kb": "KB5135566", "fixed": "10.0.26100.10248", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64", "arm64"]},
        {"kb": "KB5135659", "fixed": "10.0.26100.10185", "channel": "Hotpatch", "restart": false, "architectures": ["x64", "arm64"]}
      ],
      "iis": [
        {"kb": "KB5143579", "fixed": "10.0.26100.10251", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64", "arm64"]},
        {"kb": "KB5143587", "fixed": "10.0.26100.10187", "channel": "Hotpatch", "restart": false, "architectures": ["x64", "arm64"]}
      ],
      "framework": [
        {"kb": "KB5137282", "architectures": ["x64", "arm64"], "versions4": ["4.8.1"], "fixed35": "2.0.50727.9192", "fixed4": "4.8.9366.0", "manifest": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137282.csv"}
      ]
    },
    {
      "build": 26100,
      "name": "Windows Server 2025",
      "kind": "Server",
      "architectures": ["x64", "arm64"],
      "http": [
        {"kb": "KB5134635", "fixed": "10.0.26100.34029", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64"]},
        {"kb": "KB5134633", "fixed": "10.0.26100.33917", "channel": "Hotpatch", "restart": false, "architectures": ["x64"]}
      ],
      "httpReplacements": [
        {"kb": "KB5143439", "fixed": "10.0.26100.33919", "channel": "Hotpatch", "restart": false, "architectures": ["x64"]}
      ],
      "iis": [
        {"kb": "KB5143580", "fixed": "10.0.26100.34034", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64"]},
        {"kb": "KB5143588", "fixed": "10.0.26100.33922", "channel": "Hotpatch", "restart": false, "architectures": ["x64"]}
      ],
      "framework": [
        {"kb": "KB5137282", "architectures": ["x64", "arm64"], "versions4": ["4.8.1"], "fixed35": "2.0.50727.9192", "fixed4": "4.8.9366.0", "manifest": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137282.csv"}
      ]
    },
    {
      "build": 26200,
      "name": "Windows 11 25H2",
      "kind": "Client",
      "architectures": ["x64", "arm64"],
      "http": [
        {"kb": "KB5135566", "fixed": "10.0.26200.10248", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64", "arm64"]},
        {"kb": "KB5135659", "fixed": "10.0.26200.10185", "channel": "Hotpatch", "restart": false, "architectures": ["x64", "arm64"]}
      ],
      "iis": [
        {"kb": "KB5143579", "fixed": "10.0.26200.10251", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64", "arm64"]},
        {"kb": "KB5143587", "fixed": "10.0.26200.10187", "channel": "Hotpatch", "restart": false, "architectures": ["x64", "arm64"]}
      ],
      "framework": [
        {"kb": "KB5137282", "architectures": ["x64", "arm64"], "versions4": ["4.8.1"], "fixed35": "2.0.50727.9192", "fixed4": "4.8.9366.0", "manifest": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137282.csv"}
      ]
    },
    {
      "build": 26300,
      "name": "Windows 11 26H2",
      "kind": "Client",
      "architectures": ["x64", "arm64"],
      "http": [
        {"kb": "KB5135566", "fixed": "10.0.26300.10248", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64", "arm64"]},
        {"kb": "KB5135659", "fixed": "10.0.26300.10185", "channel": "Hotpatch", "restart": false, "architectures": ["x64", "arm64"]}
      ],
      "iis": [
        {"kb": "KB5143579", "fixed": "10.0.26300.10251", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64", "arm64"]},
        {"kb": "KB5143587", "fixed": "10.0.26300.10187", "channel": "Hotpatch", "restart": false, "architectures": ["x64", "arm64"]}
      ],
      "framework": [
        {"kb": "KB5137299", "architectures": ["x64", "arm64"], "versions4": ["4.8.1"], "fixed35": "2.0.50727.9192", "fixed4": "4.8.10011.0", "manifest": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137299.csv"}
      ]
    },
    {
      "build": 28000,
      "name": "Windows 11 26H1",
      "kind": "Client",
      "architectures": ["x64", "arm64"],
      "http": [
        {"kb": "KB5135564", "fixed": "10.0.28000.3779", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64", "arm64"]}
      ],
      "iis": [
        {"kb": "KB5143578", "fixed": "10.0.28000.3782", "channel": "Windows cumulative update", "restart": true, "architectures": ["x64", "arm64"]}
      ],
      "framework": [
        {"kb": "KB5138063", "architectures": ["x64"], "versions4": [], "fixed35": "2.0.50727.9192", "fixed4": null, "manifest": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5138063.csv"},
        {"kb": "KB5137297", "architectures": ["x64", "arm64"], "versions4": ["4.8.1"], "fixed35": null, "fixed4": "4.8.9366.0", "manifest": "https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5137297.csv"}
      ]
    }
  ]
}
'@
    $jsonCatalog | ConvertFrom-Json -ErrorAction Stop
}
#endregion

#region Local servicing inventory and patch decisions
function Get-IisPatchRegistryValue {
    param($Registry, [string]$Path, [string]$Name)

    $key = $Registry.OpenSubKey($Path)
    if ($null -ne $key) {
        try { $key.GetValue($Name) } finally { $key.Dispose() }
    }
}

function Get-IisFrameworkRelease {
    param([int]$Release)

    # These are Microsoft's published Release values, which identify a specific servicing family.
    if ($Release -in @(533320, 533325, 533509)) { return '4.8.1' }
    if ($Release -in @(528040, 528049, 528372, 528449)) { return '4.8' }
    if ($Release -in @(461808, 461814)) { return '4.7.2' }
    if ($Release -in @(461308, 461310)) { return '4.7.1' }
    if ($Release -in @(460798, 460805)) { return '4.7' }
    if ($Release -in @(394802, 394806)) { return '4.6.2' }
    return 'Unknown'
}

function Get-IisFrameworkFiles {
    param([string]$WindowsDirectory, [string]$Runtime)

    if ([string]::IsNullOrWhiteSpace($WindowsDirectory)) { return }
    $gac = 'Microsoft.NET\assembly'
    $identity = 'v4.0_4.0.0.0__b03f5f7f11d50a3a'
    if ($Runtime -eq 'v2.0.50727') {
        $gac = 'assembly'
        $identity = '2.0.0.0__b03f5f7f11d50a3a'
    }
    $locations = [ordered]@{
        Framework = @("Microsoft.NET\Framework\$Runtime\System.Web.dll", "$gac\GAC_32\System.Web\$identity\System.Web.dll")
        Framework64 = @("Microsoft.NET\Framework64\$Runtime\System.Web.dll", "$gac\GAC_64\System.Web\$identity\System.Web.dll")
    }
    if ($Runtime -eq 'v4.0.30319') {
        $locations['FrameworkArm64'] = @("Microsoft.NET\FrameworkArm64\$Runtime\System.Web.dll", "$gac\GAC_Arm64\System.Web\$identity\System.Web.dll")
    }
    foreach ($directory in $locations.Keys) {
        foreach ($relativePath in $locations[$directory]) {
            $version = $null
            try {
                $info = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $WindowsDirectory $relativePath))
                if ($info.FileVersion) {
                    $version = [version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
                }
            } catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -is [IO.FileNotFoundException] -or $cause -is [IO.DirectoryNotFoundException]) { continue }
            }
            [pscustomobject]@{ Directory = $directory; Version = $version }
        }
    }
}

function Get-IisRestartStatus {
    param($Registry)

    $pending = @()
    $unreadable = @()
    $reasons = @()
    $nextStep = $null
    $cbs = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
    $checks = [ordered]@{
        "$cbs\RebootPending" = 'Windows Component Based Servicing marked a restart as pending.'
        "$cbs\RebootInProgress" = 'Windows Component Based Servicing recorded restart processing in progress.'
        "$cbs\PackagesPending" = 'Windows Component Based Servicing recorded pending package operations.'
        'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' = 'Windows Update marked a restart as required.'
    }
    foreach ($path in $checks.Keys) {
        try {
            $key = $Registry.OpenSubKey($path)
            if ($null -ne $key) {
                $key.Dispose()
                $pending += "HKLM\$path"
                $reasons += $checks[$path]
            }
        } catch { $unreadable += "HKLM\$path" }
    }

    $path = 'SYSTEM\CurrentControlSet\Control\Session Manager'
    $name = 'PendingFileRenameOperations'
    try {
        $renames = Get-IisPatchRegistryValue $Registry $path $name
        if (@($renames | Where-Object { $_ }).Count) {
            $pending += "HKLM\$path\$name"
            $reasons += 'Windows Session Manager recorded file moves, renames, or deletions queued for the next Windows boot.'
            $nextStep = 'Run Microsoft Sysinternals PendMoves (pendmoves) locally to see the queued file operations. Identifying which KB or installer queued them requires separate evidence.'
        }
    } catch { $unreadable += "HKLM\$path\$name" }

    $status = if ($pending.Count) { 'Pending' } elseif ($unreadable.Count) { 'Unknown' } else { 'Clear' }
    $reason = switch ($status) {
        Pending { $reasons -join ' ' }
        Unknown { 'One or more registry indicators could not be read, so the restart status is unknown.' }
        Clear   { 'All checked registry indicators were readable and clear.' }
    }
    [pscustomobject]@{
        Status = $status
        PendingIndicators = $pending
        UnreadableIndicators = $unreadable
        Reason = $reason
        NextStep = $nextStep
    }
}

function Get-IisPatchInventory {
    $inventory = [pscustomobject]@{
        Build = 0
        WindowsVersion = $null
        InstallationType = ''
        Architecture = ''
        Reboot = 'Unknown'
        Restart = $null
        Net35 = 'Unknown'
        Net4 = 'Unknown'
        FrameworkRelease = @()
        Files35 = @()
        Files4 = @()
        Hotfixes = @()
    }

    $native = [Microsoft.Win32.RegistryView]::Registry32
    if ([Environment]::Is64BitOperatingSystem) { $native = [Microsoft.Win32.RegistryView]::Registry64 }
    $os = $null
    try {
        $os = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $native)
        $path = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $inventory.Build = [int](Get-IisPatchRegistryValue $os $path 'CurrentBuildNumber')
        $inventory.InstallationType = [string](Get-IisPatchRegistryValue $os $path 'InstallationType')
        $lab = Get-IisPatchRegistryValue $os $path 'BuildLabEx'
        if ($lab -match '\.(amd64|arm64|x86)(fre|chk)\.') {
            $inventory.Architecture = $Matches[1].ToLowerInvariant().Replace('amd64', 'x64')
        } else {
            $arch = $env:PROCESSOR_ARCHITEW6432
            if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
            if ($arch) { $inventory.Architecture = $arch.ToLowerInvariant().Replace('amd64', 'x64') }
        }
        $major = Get-IisPatchRegistryValue $os $path 'CurrentMajorVersionNumber'
        $minor = Get-IisPatchRegistryValue $os $path 'CurrentMinorVersionNumber'
        $revision = Get-IisPatchRegistryValue $os $path 'UBR'
        if ($null -ne $major -and $null -ne $minor -and $inventory.Build -gt 0 -and $null -ne $revision) {
            $inventory.WindowsVersion = [version]::new($major, $minor, $inventory.Build, $revision)
        }
    } catch { Write-Verbose 'Windows release or build inventory was incomplete.' }

    $inventory.Restart = Get-IisRestartStatus $os
    $inventory.Reboot = $inventory.Restart.Status
    if ($null -ne $os) { $os.Dispose() }

    $windowsDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
    $inventory.Files35 = @(Get-IisFrameworkFiles $windowsDirectory 'v2.0.50727')
    $inventory.Files4 = @(Get-IisFrameworkFiles $windowsDirectory 'v4.0.30319')
    $ndp = 'SOFTWARE\Microsoft\NET Framework Setup\NDP'
    $view35 = @()
    $view4 = @()
    $registryUnreadable = $false
    foreach ($view in @('Registry32', $native.ToString()) | Select-Object -Unique) {
        $registry = $null
        try {
            $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
            $view35 += Get-IisPatchRegistryValue $registry "$ndp\v3.5" 'Install'
            $view4 += Get-IisPatchRegistryValue $registry "$ndp\v4\Full" 'Release'
        } catch { $registryUnreadable = $true }
        finally { if ($null -ne $registry) { $registry.Dispose() } }
    }
    if ($view35 -contains 1) {
        $inventory.Net35 = '3.5'
    } elseif (-not $registryUnreadable -and $inventory.Build -ne 28000 -and ($view35 -contains 0 -or ($windowsDirectory -and $inventory.Files35.Count -eq 0))) {
        $inventory.Net35 = 'NotInstalled'
    }
    $inventory.FrameworkRelease = @($view4 | Where-Object { $null -ne $_ } | Select-Object -Unique)
    $releases = @($inventory.FrameworkRelease | ForEach-Object { Get-IisFrameworkRelease $_ } | Select-Object -Unique)
    if ($releases.Count -eq 1) {
        $inventory.Net4 = $releases[0]
    } elseif ($releases.Count -eq 0 -and -not $registryUnreadable -and $windowsDirectory -and $inventory.Files4.Count -eq 0) {
        $inventory.Net4 = 'NotInstalled'
    }
    try {
        $inventory.Hotfixes = @(Get-HotFix -ErrorAction Stop | Select-Object -ExpandProperty HotFixID)
    } catch { Write-Verbose 'Local hotfix inventory was unavailable.' }

    $inventory
}

function New-IisPatchResult {
    param([string]$CVE, [string]$Component, [string]$Status, [string]$Evidence, [string]$Action, [string[]]$KB)

    $ids = @($KB | Where-Object { $_ -match '^KB\d+$' } | Select-Object -Unique)
    [pscustomobject]@{
        CVE = $CVE
        Component = $Component
        Status = $Status
        Evidence = $Evidence
        Action = $Action
        KB = $ids -join ', '
        URL = "https://msrc.microsoft.com/update-guide/vulnerability/$CVE"
        UpdateUrls = @($ids | ForEach-Object { "https://support.microsoft.com/help/$($_.Substring(2))" })
    }
}

function Get-IisWindowsPatchResult {
    param($Inventory, $Windows, [string]$CVE, [string]$Component, $Fixes, $Replacements, $Earlier)

    $applicable = @($Fixes | Where-Object { $_.architectures -contains $Inventory.Architecture })
    $replacementsForHost = @($Replacements | Where-Object { $_.architectures -contains $Inventory.Architecture })
    $earlierForHost = @($Earlier | Where-Object { $_.architectures -contains $Inventory.Architecture })
    $candidates = @($applicable + $replacementsForHost)
    if ($applicable.Count -eq 0) {
        return (New-IisPatchResult $CVE $Component 'NotInCatalog' 'The Microsoft advisory snapshot has no verified Windows update for this release and architecture.' 'Check the current Microsoft advisory and servicing eligibility for this host.' @())
    }

    $product = $Windows.name
    if ($Inventory.InstallationType -eq 'Server Core') { $product += ' Server Core' }
    $evidence = "$product $($Inventory.Architecture)."
    $choices = ($applicable | ForEach-Object { "$($_.kb) ($($_.channel), $($_.fixed))" }) -join ', '
    $remediation = "Confirm the servicing channel and install the applicable Microsoft update or a verified cumulative replacement. Cataloged fixes are $choices. Restart if required by Microsoft and rerun the assessment."
    $version = $Inventory.WindowsVersion
    $exact = @($candidates | Where-Object { $version -eq [version]$_.fixed })
    $recorded = @($candidates | Where-Object { $Inventory.Hotfixes -contains $_.kb })
    $minimum = [version]($applicable | ForEach-Object { [version]$_.fixed } | Sort-Object | Select-Object -First 1)
    $standard = $applicable | Where-Object { $_.channel -eq 'Windows cumulative update' } | Select-Object -First 1
    $knownEarlier = @($earlierForHost | Where-Object { $version -eq [version]$_.fixed })

    $status = 'Unknown'
    $action = $remediation
    $kb = @($candidates | ForEach-Object { $_.kb })
    $restartRequired = $true
    if ($null -eq $version -or $version.Major -ne 10 -or $version.Minor -ne 0) {
        $evidence += ' The full Windows build could not be verified.'
    } else {
        $evidence += " Windows build $version."
        if ($exact.Count -gt 0) {
            $match = $exact[0]
            $kb = @($match.kb)
            $restartRequired = $match.restart
            $evidence += " This matches $($match.kb) ($($match.channel))."
            $status = 'Fixed'
        } elseif ($null -ne $standard -and $version -gt [version]$standard.fixed) {
            $evidence += " This is above $($standard.fixed) on the same Windows cumulative servicing branch."
            $status = 'Fixed'
        } elseif ($knownEarlier.Count -gt 0 -or $version -lt $minimum) {
            $evidence += ' This is below the applicable fix build.'
            $status = 'BelowFix'
        } else {
            $evidence += ' The build falls between the cataloged standard and Hotpatch fixes. The servicing channel or superseding update must be confirmed.'
        }
    }

    if ($recorded.Count -gt 0) {
        $evidence += " Local hotfix inventory lists $(($recorded.kb | Select-Object -Unique) -join ', ')."
        if ($status -eq 'BelowFix' -and $Inventory.Reboot -ne 'Pending') { $status = 'Unknown' }
    }
    if ($Inventory.Reboot -eq 'Pending') {
        $evidence += ' A host-wide Windows restart indicator is present. See Host context for the registry evidence.'
        if ($restartRequired -and ($status -eq 'Fixed' -or $recorded.Count -gt 0)) {
            $status = 'PendingRestart'
            $action = 'Complete the pending restart in a maintenance window, then rerun the assessment.'
        } elseif ($status -eq 'Fixed') {
            $action = 'This Hotpatch takes effect without a restart. Confirm the separate pending servicing work.'
        }
    } elseif ($status -eq 'Fixed') {
        $action = 'Keep the applicable Windows servicing branch current.'
        if ($Inventory.Reboot -eq 'Unknown' -and $restartRequired) {
            $status = 'Unknown'
            $evidence += ' Restart status could not be verified.'
            $action = 'Confirm update completion and restart status locally, then rerun the assessment.'
        }
    }

    New-IisPatchResult $CVE $Component $status $evidence $action $kb
}

function Get-IisFrameworkPatchResult {
    param($Inventory, $Windows, [string]$CVE, [bool]$Net35)

    $component = '.NET Framework 4.x (ASP.NET)'
    $family = $Inventory.Net4
    $files = $Inventory.Files4
    $fixedProperty = 'fixed4'
    if ($Net35) {
        $component = '.NET Framework 3.5 (ASP.NET)'
        $family = $Inventory.Net35
        $files = $Inventory.Files35
        $fixedProperty = 'fixed35'
    }
    if ($family -eq 'NotInstalled') {
        return (New-IisPatchResult $CVE $component 'NotInstalled' 'Local .NET Framework installation inventory indicates this runtime is absent.' 'Reassess if this runtime is enabled or installed.' @())
    }
    $available = @($Windows.framework | Where-Object { $_.$fixedProperty -and $_.architectures -contains $Inventory.Architecture })
    $applicable = @($available | Where-Object { $_.versions4 -contains $Inventory.Net4 })
    if ($Net35 -and $available.Count -eq 1) { $applicable = $available }

    if ($family -eq 'Unknown' -or ($Net35 -and $applicable.Count -eq 0 -and $available.Count -gt 1)) {
        $evidence = 'The installed .NET Framework version or its update combination could not be identified.'
        $possible = @()
        if ($Net35 -and $available.Count -eq 1) {
            $possible = @($available[0].kb)
            $evidence += " If .NET Framework 3.5 is installed, Microsoft lists $($available[0].kb) for this Windows release and architecture."
        }
        $releaseValue = $Inventory.PSObject.Properties['FrameworkRelease']
        if (-not $Net35 -and $null -ne $releaseValue -and $releaseValue.Value.Count -gt 0) {
            $evidence += " Observed .NET Framework Release values are $($releaseValue.Value -join ', ')."
        }
        return (New-IisPatchResult $CVE $component 'Unknown' $evidence 'Verify the .NET Framework installation and select the package for its version and Windows architecture.' $possible)
    }
    if ($applicable.Count -ne 1) {
        return (New-IisPatchResult $CVE $component 'NotInCatalog' "The advisory snapshot has no verified update for .NET Framework $family on this Windows release and architecture." 'Check the current Microsoft advisory for this specific framework and Windows architecture.' @())
    }

    $update = $applicable[0]
    $kb = @($update.kb)
    $choices = $update.kb
    if ($update.PSObject.Properties['windowsReplacement']) {
        $kb += $update.windowsReplacement
        $choices += " or its Windows cumulative replacement $($update.windowsReplacement)"
    }
    $remediation = "Install the applicable $choices update or a Microsoft-verified replacement. Restart as required by the update and rerun the assessment."
    $evidence = ".NET Framework $family on $($Windows.name) $($Inventory.Architecture). Microsoft lists System.Web.dll version $($update.$fixedProperty) in $($update.kb)."
    $offering = $Windows.PSObject.Properties['frameworkOfferingKB']
    if ($null -ne $offering) {
        $remediation += " The Windows Update offering for this release is $($offering.Value)."
    }
    $recorded = @($kb | Where-Object { $Inventory.Hotfixes -contains $_ })
    if ($recorded.Count -gt 0) { $evidence += " Local hotfix inventory lists $($recorded -join ', ')." }

    $fixed = [version]$update.$fixedProperty
    $comparable = @($files | Where-Object {
        $null -ne $_.Version -and $_.Version.Major -eq $fixed.Major -and (
            ($fixed.Major -eq 2 -and $_.Version.Minor -eq 0 -and $_.Version.Build -eq $fixed.Build) -or
            ($fixed.Major -eq 4 -and $_.Version.Minor -le $fixed.Minor)
        )
    })
    if ($files.Count -gt 0) {
        $evidence += " Installed System.Web.dll files are $(($files | ForEach-Object { "$($_.Directory) $($_.Version)" } | Select-Object -Unique) -join ', ')."
    }
    # The manifests can list different runtime directories for packages on different native architectures.
    $required = @('Framework', 'Framework64')
    if ($Inventory.Architecture -eq 'x86' -or ($Inventory.Architecture -eq 'arm64' -and $update.kb -eq 'KB5137288')) {
        $required = @('Framework')
    } elseif ($update.kb -eq 'KB5138063') {
        $required = @('Framework64')
    } elseif (-not $Net35 -and $Inventory.Architecture -eq 'arm64' -and $family -eq '4.8.1') {
        $required += 'FrameworkArm64'
    }
    $observedDirectories = @($comparable | ForEach-Object { $_.Directory })
    $missing = @($required | Where-Object { $observedDirectories -notcontains $_ })
    $below = @($comparable | Where-Object { $_.Directory -in $required -and $_.Version -lt $fixed })
    $unverifiedCopies = @($files | Where-Object { $_.Directory -notin $required })

    $status = 'Unknown'
    $action = $remediation
    if ($below.Count -gt 0) {
        $status = 'BelowFix'
    } elseif ($unverifiedCopies.Count -gt 0) {
        $evidence += ' An installed copy is outside the runtime directories verified for this package and architecture.'
        $action = 'Check which runtime directories the application uses and verify servicing for the additional copy with Microsoft.'
    } elseif ($missing.Count -eq 0 -and $comparable.Count -eq $files.Count) {
        $status = 'Fixed'
        $action = 'Keep the applicable .NET Framework branch current.'
    } else {
        $evidence += ' The applicable installed file versions could not all be verified.'
        $action = 'Verify the installed component update and System.Web.dll versions against the Microsoft file manifest. ' + $remediation
    }
    if ($Inventory.Reboot -eq 'Pending') {
        $evidence += ' A host-wide Windows restart indicator is present. See Host context for the registry evidence.'
        if ($status -eq 'Fixed' -or $recorded.Count -gt 0) {
            $status = 'PendingRestart'
            $action = 'Complete the pending restart in a maintenance window, then rerun the assessment.'
        }
    } elseif ($Inventory.Reboot -eq 'Unknown' -and $status -eq 'Fixed') {
        $status = 'Unknown'
        $evidence += ' Restart status could not be verified.'
        $action = 'Confirm update completion and restart status locally, then rerun the assessment.'
    }

    New-IisPatchResult $CVE $component $status $evidence $action $kb
}

function Get-IisPatchAssessment {
    [CmdletBinding()]
    param($Inventory = (Get-IisPatchInventory))

    $catalog = Get-IisEmbeddedCatalog
    if ($catalog.schema -ne 1) { throw 'Unsupported IIS assessment patch catalog schema.' }

    $kind = $inventory.InstallationType
    if ($kind -eq 'Server Core') { $kind = 'Server' }
    $platform = $catalog.windows | Where-Object {
        $_.build -eq $inventory.Build -and $_.kind -eq $kind -and $_.architectures -contains $inventory.Architecture
    } | Select-Object -First 1

    if ($null -eq $platform) {
        $status = 'NotInCatalog'
        $evidence = 'The Windows release and architecture do not match a platform in this Microsoft advisory snapshot.'
        if (-not $inventory.Build -or $kind -notin @('Client', 'Server') -or -not $inventory.Architecture) {
            $status = 'Unknown'
            $evidence = 'Windows release, installation type or native operating-system architecture could not be identified.'
        }
        $observed = @($inventory.WindowsVersion, $inventory.InstallationType, $inventory.Architecture | Where-Object { $_ })
        if ($null -eq $inventory.WindowsVersion -and $inventory.Build -gt 0) { $observed += "build $($inventory.Build)" }
        if ($observed.Count -gt 0) { $evidence += " Observed $($observed -join ', ')." }
        $action = 'Check Microsoft servicing eligibility and the current advisory for the installed Windows and .NET Framework versions. Move to a supported release if the host is outside servicing.'
        New-IisPatchResult $catalog.advisories.http 'HTTP.sys' $status $evidence $action @()
        New-IisPatchResult $catalog.advisories.iis 'IIS' $status $evidence $action @()
        New-IisPatchResult $catalog.advisories.framework '.NET Framework 3.5 (ASP.NET)' $status $evidence $action @()
        New-IisPatchResult $catalog.advisories.framework '.NET Framework 4.x (ASP.NET)' $status $evidence $action @()
        return
    }

    $previousUpdates = @($platform.http)
    $replacements = @($platform.iis)
    if ($platform.PSObject.Properties['httpReplacements']) {
        $previousUpdates += $platform.httpReplacements
        $replacements += $platform.httpReplacements
    }
    if ($platform.PSObject.Properties['httpOutsideAffectedList'] -and $platform.httpOutsideAffectedList) {
        New-IisPatchResult $catalog.advisories.http 'HTTP.sys' 'NotListedAffected' "Microsoft's affected-product list for this advisory omits $($platform.name) $($inventory.Architecture)." 'No HTTP.sys update is indicated for this advisory in this snapshot.' @()
    } else {
        Get-IisWindowsPatchResult $inventory $platform $catalog.advisories.http 'HTTP.sys' $platform.http $replacements @()
    }
    Get-IisWindowsPatchResult $inventory $platform $catalog.advisories.iis 'IIS' $platform.iis @() $previousUpdates
    Get-IisFrameworkPatchResult $inventory $platform $catalog.advisories.framework $true
    Get-IisFrameworkPatchResult $inventory $platform $catalog.advisories.framework $false
}
#endregion

#region IIS and HTTPERR configuration and log analysis
function ConvertTo-IisLocalLogPath {
    param([string]$Path)

    if ($Path -notmatch '^[A-Za-z]:[\\/]') { return }
    try {
        $fullPath = [IO.Path]::GetFullPath($Path)
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($fullPath))
        if ($drive.DriveType -ne [IO.DriveType]::Network) {
            $fullPath.TrimEnd('\', '/')
        }
    }
    catch {
        # A path that cannot be normalized cannot establish a configuration match.
    }
}

function Get-IisConfiguredSiteContext {
    param([Xml.XmlElement]$Site, [Xml.XmlElement]$ApplicationDefaults, [string]$Path)

    $applications = $Site.SelectNodes('application')
    $siteDefaults = $Site.SelectSingleNode('applicationDefaults')
    $pools = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $poolsComplete = $true
    foreach ($application in $applications) {
        $pool = ''
        foreach ($element in $application, $siteDefaults, $ApplicationDefaults) {
            if ($null -ne $element -and $element.HasAttribute('applicationPool')) {
                $pool = $element.GetAttribute('applicationPool')
                break
            }
        }
        if ([string]::IsNullOrWhiteSpace($pool)) {
            $poolsComplete = $false
        } else {
            $null = $pools.Add($pool)
        }
    }

    [pscustomobject]@{
        Path = $Path
        SiteId = $Site.GetAttribute('id')
        SiteName = $Site.GetAttribute('name')
        ApplicationCount = $applications.Count
        ApplicationPools = @($pools | Sort-Object)
        ApplicationPoolsComplete = $poolsComplete
    }
}

function Get-IisLogSiteContext {
    param([string]$Path, [object[]]$SiteLogConfiguration)

    if (-not $SiteLogConfiguration) { return }
    $normalized = ConvertTo-IisLocalLogPath $Path
    if (-not $normalized) { return }

    $matchingSites = @($SiteLogConfiguration | Where-Object {
        [string]::Equals($_.Path, $normalized, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($matchingSites.Count -eq 1 -and -not [string]::IsNullOrWhiteSpace($matchingSites[0].SiteName)) {
        $matchingSites[0]
    }
}

function Get-IisConfiguredLogLocation {
    param([xml]$LogConfiguration, [xml]$SiteConfiguration, [string]$DefaultDirectory, [ref]$SiteLogConfiguration)

    if ($null -ne $SiteLogConfiguration) { $SiteLogConfiguration.Value = @() }

    $applicationHost = $LogConfiguration.SelectSingleNode('/system.applicationHost | /configuration/system.applicationHost')
    if ($null -eq $applicationHost) {
        throw 'IIS returned no server configuration.'
    }
    $log = $applicationHost.SelectSingleNode('log')
    $mode = 'Site'
    if ($null -ne $log) {
        $mode = $log.GetAttribute('centralLogFileMode')
    }
    if ($mode -in 'CentralW3C', 'CentralBinary', '1', '2') {
        $binaryMode = $mode -in 'CentralBinary', '1'
        $elementName = if ($binaryMode) { 'centralBinaryLogFile' } else { 'centralW3CLogFile' }
        $central = $log.SelectSingleNode($elementName)
        $directory = $DefaultDirectory
        if ($null -ne $central) {
            if ($central.GetAttribute('directory')) {
                $directory = $central.GetAttribute('directory')
            }
            if ($central.GetAttribute('enabled') -in 'false', '0') {
                Write-Warning 'IIS central request logging is disabled. The directory can still contain historical logs.'
            }
        }
        if ($binaryMode) {
            Write-Warning 'IIS uses central binary logging. This assessment reads W3C and HTTPERR text logs.'
        }
        [Environment]::ExpandEnvironmentVariables($directory)
        return
    }

    $sites = $SiteConfiguration.SelectSingleNode('/system.applicationHost/sites | /configuration/system.applicationHost/sites')
    if ($null -eq $sites) {
        throw 'IIS returned no site logging configuration.'
    }

    $defaults = $sites.SelectSingleNode('siteDefaults/logFile')
    $collectContext = $null -ne $SiteLogConfiguration -and $mode -in '', 'Site', '0'
    if ($collectContext) {
        $context = [Collections.Generic.List[object]]::new()
        $applicationDefaults = $sites.SelectSingleNode('applicationDefaults')
    }
    foreach ($site in $sites.SelectNodes('site')) {
        $id = $site.GetAttribute('id')
        if ($id -notmatch '^[0-9]+$') {
            Write-Warning 'IIS returned a site without a valid numeric ID. Its request log directory could not be determined.'
            continue
        }

        $siteLog = $site.SelectSingleNode('logFile')
        $settings = @{ directory = $DefaultDirectory; enabled = 'true'; logFormat = 'W3C'; logTargetW3C = 'File' }
        foreach ($element in $defaults, $siteLog) {
            if ($null -eq $element) {
                continue
            }
            foreach ($attribute in 'directory', 'enabled', 'logFormat', 'logTargetW3C') {
                if ($element.GetAttribute($attribute)) {
                    $settings[$attribute] = $element.GetAttribute($attribute)
                }
            }
        }

        $targetFlags = 0
        $writesFiles = ($settings.logTargetW3C -split '\s*,\s*') -contains 'File'
        if ([int]::TryParse($settings.logTargetW3C, [ref]$targetFlags)) { $writesFiles = ($targetFlags -band 1) -ne 0 }
        $isW3C = $settings.logFormat -in 'W3C', '2'
        if ($settings.enabled -in 'false', '0' -or ($isW3C -and -not $writesFiles)) {
            Write-Warning "IIS site ID $id does not write request logs to disk under its current settings. The directory can still contain historical logs."
        }
        elseif (-not $isW3C) {
            Write-Warning "IIS site ID $id uses a non-W3C format. This assessment reads W3C and HTTPERR text logs."
        }

        $directory = [IO.Path]::Combine([Environment]::ExpandEnvironmentVariables($settings.directory), "W3SVC$id")
        $directory
        if ($collectContext -and $settings.enabled -in 'true', '1' -and
            (($isW3C -and $writesFiles) -or $settings.logFormat -in 'IIS', 'NCSA', '0', '1')) {
            $normalized = ConvertTo-IisLocalLogPath $directory
            if ($normalized) {
                $context.Add((Get-IisConfiguredSiteContext $site $applicationDefaults $normalized))
            }
        }
    }
    if ($collectContext) { $SiteLogConfiguration.Value = $context.ToArray() }
}

function Read-IisConfigurationXml {
    param([string]$Path)

    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create($Path)
    try {
        $document.Load($reader)
        $document
    }
    finally {
        $reader.Dispose()
    }
}

function Get-IisLocalConfiguredLogLocation {
    param([string]$IisDirectory, [string]$DefaultDirectory, [ref]$SiteLogConfiguration)

    if ($null -ne $SiteLogConfiguration) { $SiteLogConfiguration.Value = @() }

    $configurationDirectory = Join-Path $IisDirectory 'config'
    $redirectionPath = Join-Path $configurationDirectory 'redirection.config'
    try {
        $null = Get-Item -LiteralPath $redirectionPath -ErrorAction Stop
        $redirection = Read-IisConfigurationXml $redirectionPath
        $redirectionSetting = $redirection.SelectSingleNode('/configuration/configurationRedirection')
        if ($null -ne $redirectionSetting -and ($redirectionSetting.GetAttribute('enabled') -in 'true', '1' -or
            $redirectionSetting.HasAttribute('configSource') -or $redirectionSetting.HasAttribute('configProtectionProvider'))) {
            throw 'The local file is not authoritative when shared IIS configuration is enabled.'
        }
    }
    catch [System.Management.Automation.ItemNotFoundException] {
        # A server without a redirection file uses the local configuration.
    }

    $configuration = Read-IisConfigurationXml (Join-Path $configurationDirectory 'applicationHost.config')
    $sections = $configuration.SelectNodes('/configuration/system.applicationHost/log | /configuration/system.applicationHost/sites')
    foreach ($section in $sections) {
        if ($section.HasAttribute('configSource') -or $section.HasAttribute('configProtectionProvider')) {
            throw 'The local logging configuration depends on another configuration source.'
        }
    }
    if ($configuration.SelectSingleNode('/configuration/location/system.applicationHost/log | /configuration/location/system.applicationHost/sites')) {
        $SiteLogConfiguration = $null
    }
    Get-IisConfiguredLogLocation $configuration $configuration $DefaultDirectory -SiteLogConfiguration $SiteLogConfiguration
}

function Get-IisLogLocation {
    [CmdletBinding()]
    param([ref]$SiteLogConfiguration)

    if ($null -ne $SiteLogConfiguration) { $SiteLogConfiguration.Value = @() }

    $defaultIis = [Environment]::ExpandEnvironmentVariables('%SystemDrive%\inetpub\logs\LogFiles')
    $iisDirectory = Join-Path $env:SystemRoot 'System32\inetsrv'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $iisDirectory = Join-Path $env:SystemRoot 'Sysnative\inetsrv'
    }
    try {
        $appcmd = Join-Path $iisDirectory 'appcmd.exe'
        if (-not (Test-Path -LiteralPath $appcmd -PathType Leaf)) {
            throw 'IIS configuration utility unavailable.'
        }

        $logOutput = & $appcmd list config /section:system.applicationHost/log 2>$null
        if ($LASTEXITCODE -ne 0) {
            throw 'IIS server logging configuration unavailable.'
        }
        [xml]$logConfiguration = $logOutput -join [Environment]::NewLine
        $siteConfiguration = $null
        if ($logConfiguration.SelectSingleNode('/system.applicationHost/log').GetAttribute('centralLogFileMode') -notin 'CentralW3C', 'CentralBinary', '1', '2') {
            # AppCmd reads active IIS configuration, including shared configuration.
            $siteOutput = & $appcmd list config /section:system.applicationHost/sites 2>$null
            if ($LASTEXITCODE -ne 0) {
                throw 'IIS site logging configuration unavailable.'
            }
            [xml]$siteConfiguration = $siteOutput -join [Environment]::NewLine
        }
        $locations = @(Get-IisConfiguredLogLocation $logConfiguration $siteConfiguration $defaultIis -SiteLogConfiguration $SiteLogConfiguration)
    }
    catch {
        try {
            $locations = @(Get-IisLocalConfiguredLogLocation $iisDirectory $defaultIis -SiteLogConfiguration $SiteLogConfiguration)
        }
        catch {
            Write-Warning 'The active IIS logging configuration could not be read. Checking the default IIS log location. Supply custom log directories if applicable.'
            $locations = @($defaultIis)
        }
    }
    if ($locations.Count -eq 0) {
        Write-Warning 'IIS configuration returned no site log directories. Checking the default location for historical logs.'
        $locations = @($defaultIis)
    }

    $httpErrorBase = [Environment]::ExpandEnvironmentVariables('%SystemRoot%\System32\LogFiles')
    try {
        $httpRegistry = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\HTTP\Parameters')
        if ($null -ne $httpRegistry) {
            try {
                $configuredBase = $httpRegistry.GetValue('ErrorLoggingDir')
                if ($configuredBase -is [string] -and -not [string]::IsNullOrWhiteSpace($configuredBase)) {
                    $httpErrorBase = [Environment]::ExpandEnvironmentVariables($configuredBase)
                }
                if ($httpRegistry.GetValue('EnableErrorLogging', 1) -eq 0) {
                    Write-Warning 'HTTP.sys error logging is disabled. The directory can still contain historical logs.'
                }
            }
            finally {
                $httpRegistry.Dispose()
            }
        }
    }
    catch {
        Write-Warning 'The HTTP.sys logging registry settings could not be read. Checking the default HTTPERR location.'
    }

    $locations += [IO.Path]::Combine($httpErrorBase, 'HTTPERR')
    $locations | Select-Object -Unique
}

function Add-IisLogFinding {
    param($Finding, [datetime]$Timestamp, [string]$File, [long]$Line, $Related, [string]$Observed, $Source)

    $Finding.Count += 1
    if ($Source) { $Source.RuleMatches[$Finding.Rule] += 1L }
    if ($Finding.Examples.Count -lt 10) {
        $example = [ordered]@{
            TimestampUtc = $Timestamp.ToString('o')
            File = $File
            Line = $Line
            Related = $Related
        }
        if ($Observed) { $example.Observed = $Observed }
        $Finding.Examples.Add([pscustomobject]$example)
    }
}

function Add-IisMatchingLogRecord {
    param($Coverage, $Source, $FilesWithFindings, [string]$File)

    $Coverage.MatchingRecords += 1
    $Source.MatchingRecords += 1
    if ($FilesWithFindings.Add($File)) {
        $Coverage.FilesWithFindings += 1
    }
}

function ConvertTo-IisUtc {
    param([datetime]$Timestamp)

    if ($Timestamp.Kind -eq [DateTimeKind]::Unspecified) {
        return [datetime]::SpecifyKind($Timestamp, [DateTimeKind]::Utc)
    }
    return $Timestamp.ToUniversalTime()
}

function Test-IisLegacyHttpErrorReasonField {
    param([string[]]$Values)

    # In the documented 12-column legacy layout the reason follows the unused site ID.
    # Verify the surrounding fields before attributing a reason to a headerless row.
    $clientAddress = $null
    $serverAddress = $null
    return ($Values.Count -eq 12 -and $Values[10] -eq '-' -and
        $Values[9] -match '^(?:-|[0-9]{1,3})$' -and
        $Values[6] -match '^(?:-|HTTP/(?:[0-9]\.[0-9]|\?\.\?))$' -and
        $Values[3] -match '^[0-9]{1,5}$' -and [int]$Values[3] -le 65535 -and
        $Values[5] -match '^[0-9]{1,5}$' -and [int]$Values[5] -le 65535 -and
        [ipaddress]::TryParse($Values[2], [ref]$clientAddress) -and
        [ipaddress]::TryParse($Values[4], [ref]$serverAddress))
}

function Read-IisAssessmentLog {
    param($File, $Coverage, $Rules, $Correlation, $FilesWithFindings, [datetime]$StartUtc, [datetime]$EndUtc,
        $SourceCounts, [hashtable]$KnownHttpErrorReasons)

    $isHttpErr = $File.Name -match '^httperr'
    $source = if ($isHttpErr) { $SourceCounts.HTTPERR } else { $SourceCounts.IIS }
    $startedWithHeader = $false
    $columnCount = 0
    $columns = @{}
    $reasonColumn = -1
    $reader = $null
    $stream = $null
    $lineNumber = 0L
    $parsedRecords = 0L
    $unsupportedRows = 0L
    $styles = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $culture = [Globalization.CultureInfo]::InvariantCulture

    try {
        $share = [IO.FileShare]'ReadWrite, Delete'
        $stream = [IO.File]::Open($File.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
        $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
        while ($null -ne ($line = $reader.ReadLine())) {
            $lineNumber += 1
            $line = $line.Trim()
            if ($line.StartsWith('#')) {
                if ($line -match '^#Fields:\s*(.*)$') {
                    $startedWithHeader = $true
                    $fields = @($Matches[1] -split '\s+' | Where-Object { $_ })
                    $columns = @{}
                    $columnCount = $fields.Count
                    for ($index = 0; $index -lt $fields.Count; $index++) {
                        $columns[$fields[$index]] = $index
                    }
                    $reasonColumn = if ($isHttpErr -and @($fields -eq 's-reason').Count -eq 1) { $columns['s-reason'] } else { -1 }
                }
                continue
            }
            if ($line.Length -eq 0) {
                continue
            }

            $values = $line -split '\s+'
            if ($isHttpErr -and -not $startedWithHeader -and $values.Count -eq 12 -and $columnCount -eq 0) {
                # The documented legacy headerless HTTP API format has 12 columns.
                $columnCount = 12
                $columns = @{ date = 0; time = 1; 'c-ip' = 2; 'cs-version' = 6; 'cs-uri' = 8; 'sc-status' = 9; 's-siteid' = 10 }
            }
            if (-not $columns.ContainsKey('date') -or -not $columns.ContainsKey('time')) {
                $unsupportedRows += 1
                continue
            }
            if ($values.Count -ne $columnCount) {
                $Coverage.MalformedRows += 1
                continue
            }

            $timestamp = [datetime]::MinValue
            if (-not [datetime]::TryParseExact(($values[$columns.date] + ' ' + $values[$columns.time]), 'yyyy-MM-dd HH:mm:ss', $culture, $styles, [ref]$timestamp)) {
                $Coverage.MalformedRows += 1
                continue
            }
            $parsedRecords += 1
            if ($timestamp -lt $StartUtc -or $timestamp -ge $EndUtc) {
                $Coverage.RecordsOutsideWindow += 1
                continue
            }
            $Coverage.RecordsInWindow += 1
            $source.RecordsInWindow += 1
            if ($null -eq $Coverage.FirstRecordUtc -or $timestamp -lt $Coverage.FirstRecordUtc) { $Coverage.FirstRecordUtc = $timestamp }
            if ($null -eq $Coverage.LastRecordUtc -or $timestamp -gt $Coverage.LastRecordUtc) { $Coverage.LastRecordUtc = $timestamp }
            if (-not $isHttpErr) {
                $Coverage.IisRecordsInWindow += 1
                if (-not $columns.ContainsKey('cs-username')) { $Coverage.IisRecordsWithoutUsernameField += 1 }
            }

            $pathField = 'cs-uri-stem'
            if (-not $columns.ContainsKey($pathField)) {
                $pathField = 'cs-uri'
            }
            if (-not $columns.ContainsKey($pathField) -or $values[$columns[$pathField]] -eq '-') {
                $Coverage.RecordsWithoutPath += 1
                $source.RecordsWithoutPath += 1
                if ($isHttpErr) {
                    $knownReason = if ($reasonColumn -ge 0) {
                        $KnownHttpErrorReasons[$values[$reasonColumn]]
                    }
                    elseif (-not $startedWithHeader -and (Test-IisLegacyHttpErrorReasonField $values)) {
                        $KnownHttpErrorReasons[$values[11]]
                    }
                    $reason = if ($knownReason) { $knownReason } else { 'Unknown' }
                    $source.MissingPathReasons[$reason] += 1L
                }
                else {
                    $Coverage.IisRecordsWithoutPath += 1
                }
                continue
            }
            $path = $values[$columns[$pathField]]
            if ($pathField -eq 'cs-uri') {
                $path = ($path -split '\?', 2)[0]
            }

            $Rules.NemesIis.EligibleRecords += 1
            $matched = $false
            $recordedStatus = if ($columns.ContainsKey('sc-status') -and $values[$columns['sc-status']] -match '^[0-9]{3}$') {
                $values[$columns['sc-status']]
            }
            $aspNetPath = $path -match '\.(?:aspx|ashx|asmx|axd)(?:[/\\]|$)'
            if ($aspNetPath) {
                $encodedCharacters = $path -match '%(?:22|0[ad]|e2%80%(?:a8|a9)|e2%80%(?:9c|9d))'
                $sessionMarker = $path -match '\(X\(A\)\)'
                $longPath = $path.Length -ge 512 -and $path -match '(?:[/\\])\.{2,}(?:[/\\])'
                if ($encodedCharacters -or $sessionMarker -or $longPath) {
                    $observed = @(
                        if ($encodedCharacters) { 'Encoded punctuation or line breaks' }
                        if ($sessionMarker) { 'Cookieless session marker' }
                        if ($longPath) { 'Long path with parent-directory-like segments' }
                        if ($recordedStatus) { "HTTP status $recordedStatus" }
                    ) -join ', '
                    Add-IisLogFinding $Rules.NemesIis $timestamp $File.FullName $lineNumber -Source $source -Observed $observed
                    $matched = $true
                }
            }

            if (-not $recordedStatus) {
                $Coverage.RecordsWithoutStatus += 1
                if (-not $isHttpErr) { $Coverage.IisRecordsWithoutStatus += 1 }
                if ($matched) {
                    Add-IisMatchingLogRecord $Coverage $source $FilesWithFindings $File.FullName
                }
                continue
            }
            $status = [int]$recordedStatus
            $Rules.ShortName404.EligibleRecords += 1
            $Rules.ShortName206.EligibleRecords += 1

            $shortConfigName = $path -match '(?:^|[/\\])web[^/\\.]{0,3}(?:~|%7e)\d{1,4}\.con(?:[/\\]|$)'
            $knownProtocol = $false
            $http2Or3 = $false
            if ($columns.ContainsKey('cs-version')) {
                $protocol = $values[$columns['cs-version']]
                $knownProtocol = $protocol -match '^HTTP/\d+(?:\.\d+)?$'
                $http2Or3 = $protocol -match '^HTTP/[23](?:\.\d+)?$'
            }
            if (-not $knownProtocol) {
                $Coverage.RecordsWithoutProtocol += 1
            }
            if ($status -eq 404 -and $shortConfigName) {
                Add-IisLogFinding $Rules.ShortName404 $timestamp $File.FullName $lineNumber -Source $source -Observed 'Short-name path pattern, HTTP status 404'
                $matched = $true
            }
            if ($status -eq 206 -and $shortConfigName -and (-not $knownProtocol -or $http2Or3)) {
                $protocolDescription = if (-not $knownProtocol) { 'protocol unavailable or unrecognized' }
                elseif ($protocol -match '^HTTP/2') { 'HTTP/2' }
                else { 'HTTP/3' }
                Add-IisLogFinding $Rules.ShortName206 $timestamp $File.FullName $lineNumber -Source $source -Observed "Short-name path pattern, HTTP status 206, $protocolDescription"
                $matched = $true
            }

            # Only request logs with a user field can report the anonymous placeholder.
            if (-not $isHttpErr -and $columns.ContainsKey('cs-username')) {
                $Rules.FormsPath.EligibleRecords += 1
                if ($status -ge 200 -and $status -lt 300 -and $values[$columns['cs-username']] -eq '-' -and $aspNetPath -and
                    $path -match '%(?:2f|5c|2e)|(?:[/\\])\.{1,2}(?:[/\\])|\\') {
                    Add-IisLogFinding $Rules.FormsPath $timestamp $File.FullName $lineNumber -Source $source -Observed "ASP.NET-style request with no logged username and unusual separators or directory segments, HTTP status $status"
                    $matched = $true
                }
            }
            if ($matched) {
                Add-IisMatchingLogRecord $Coverage $source $FilesWithFindings $File.FullName
            }

            if (-not $isHttpErr -and $columns.ContainsKey('c-ip') -and $values[$columns['c-ip']] -ne '-') {
                $Rules.ShortNameSequence.EligibleRecords += 1
                if (($status -eq 404 -and $shortConfigName) -or ($status -eq 206 -and (-not $knownProtocol -or $http2Or3))) {
                    if ($Correlation.Records.Count -lt 100000) {
                        # Site name helps keep central W3C logs from correlating across sites.
                        $site = ''
                        if ($columns.ContainsKey('s-sitename')) {
                            $site = $values[$columns['s-sitename']]
                        }
                        $Correlation.Records.Add([pscustomobject]@{
                            Key = $File.DirectoryName + '|' + $site + '|' + $values[$columns['c-ip']]
                            Timestamp = $timestamp
                            File = $File.FullName
                            Line = $lineNumber
                            Status = $status
                        })
                    }
                    else {
                        $Correlation.Omitted += 1
                    }
                }
            }

        }
        $Coverage.FilesRead += 1
    }
    catch [IO.IOException], [UnauthorizedAccessException], [Security.SecurityException] {
        $Coverage.FilesFailed += 1
    }
    finally {
        if ($null -ne $reader) {
            $reader.Dispose()
        }
        elseif ($null -ne $stream) {
            $stream.Dispose()
        }
    }

    $Coverage.UnsupportedRows += $unsupportedRows
    if ($unsupportedRows -gt 0 -and $parsedRecords -eq 0) {
        $Coverage.UnsupportedFiles += 1
    }
}

function Get-IisLogAssessment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$LogPath,
        [Parameter(Mandatory)][datetime]$StartUtc,
        [Parameter(Mandatory)][datetime]$EndUtc,
        [object[]]$SiteLogConfiguration
    )

    $StartUtc = ConvertTo-IisUtc $StartUtc
    $EndUtc = ConvertTo-IisUtc $EndUtc
    if ($StartUtc -gt $EndUtc) {
        throw 'The assessment start time must be earlier than or equal to its end time.'
    }

    $pathFields = @('date', 'time', 'cs-uri-stem or cs-uri')
    $statusFields = $pathFields + 'sc-status'
    $definitions = [ordered]@{
        NemesIis = [ordered]@{
            Cve = 'CVE-2026-142748'
            Description = 'Unusual characters or directory segments in an ASP.NET-style path'
            WhyItMatters = 'The logged path has an ASP.NET-style extension and selected encoded punctuation or line breaks, a cookieless session marker, or a very long path with parent-directory-like segments. CERT-EU describes these patterns as leads for attempted code execution.'
            Caveat = 'Ordinary requests can match these patterns. IIS and upstream systems may normalize paths before logging. The rule uses the request path and does not check the response status.'
            FollowUp = 'Check existing proxy or WAF records for the same request. Review endpoint telemetry around the recorded UTC time for unexpected IIS worker process activity and new or modified files.'
            RequiredFields = $pathFields
        }
        ShortName404 = [ordered]@{
            Cve = 'CVE-2026-145705'
            Description = 'Request resembling a short name for web.config returned 404'
            WhyItMatters = 'The path resembles a legacy 8.3 filename alias for web.config. A 404 response can be a reconnaissance lead, including routine scanning for short filenames.'
            Caveat = 'A 404 can come from several IIS conditions. The log row alone gives no evidence that configuration data was returned.'
            FollowUp = 'Review the IIS substatus if recorded and compare neighboring requests in the original IIS or proxy logs for the same client and site.'
            RequiredFields = $statusFields
        }
        ShortName206 = [ordered]@{
            Cve = 'CVE-2026-145705'
            Description = 'Request resembling a short name for web.config returned 206 Partial Content'
            WhyItMatters = 'The response makes a possible short-name request worth reviewing for HTTP.sys information disclosure.'
            Caveat = 'The rule includes HTTP/2, HTTP/3 and unrecognized or missing HTTP versions. A 206 is also a normal response to a range request, and these logs record status and metadata. The response contents are unavailable.'
            FollowUp = 'Check existing proxy or WAF telemetry for the HTTP version, response size and nearby requests. Confirm the site and host exposure using the configuration and servicing results.'
            RequiredFields = $statusFields
        }
        ShortNameSequence = [ordered]@{
            Cve = 'CVE-2026-145705'
            Description = 'Short-name 404 followed by a 206 response within five minutes'
            WhyItMatters = 'CERT-EU describes a short-name 404 followed by a 206 for the same client as an investigation lead. IIScream uses a five-minute interval. Each qualifying later 206 contributes one contextual sequence.'
            Caveat = 'A sequence requires the same logged client address and log directory, with site name used when present. Its 206 must use HTTP/2 or HTTP/3, or have a missing or unrecognized version. It can target a different resource. Shared addresses and ordinary downloads can produce this sequence.'
            FollowUp = 'Compare both original log records with existing proxy or WAF telemetry to confirm the client, site, HTTP version and request context.'
            RequiredFields = $statusFields + 'c-ip'
        }
        FormsPath = [ordered]@{
            Cve = 'CVE-2026-105519'
            Description = 'ASP.NET-style path anomaly returned 2xx with no logged username'
            WhyItMatters = 'The path contains selected separator or dot-segment anomalies. A 2xx response is worth checking if the application protects that resource with ASP.NET Forms authentication and configuration-based access rules.'
            Caveat = 'A match requires the anonymous placeholder in cs-username. This field cannot establish the application identity or access decision, and public resources can legitimately return 2xx.'
            FollowUp = 'Verify whether the original request reached a protected resource. Compare its UTC time with existing application authentication, authorization and access logs.'
            RequiredFields = $statusFields + 'cs-username'
        }
    }
    $rules = [ordered]@{}
    foreach ($entry in $definitions.GetEnumerator()) {
        $rule = $entry.Value
        $rule.Rule = $entry.Key
        $rule.ContextOnly = $entry.Key -eq 'ShortNameSequence'
        $rule.Count = 0L
        $rule.EligibleRecords = 0L
        $rule.IneligibleRecords = 0L
        $rule.Status = 'UnableToAssess'
        $rule.Examples = [Collections.Generic.List[object]]::new()
        $rule.Result = ''
        $rule.CoverageExplanation = ''
        $rule.MissingFields = @()
        $rules[$entry.Key] = [pscustomobject]$rule
    }

    $coverage = [Collections.Generic.List[object]]::new()
    $caveats = [Collections.Generic.List[string]]::new()
    $processedFiles = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $processedRoots = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    # A configured site selected separately owns its subtree regardless of traversal order.
    $selectedSiteRoots = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($SiteLogConfiguration) {
        foreach ($selected in $LogPath) {
            $item = Get-Item -LiteralPath $selected -Force -ErrorAction SilentlyContinue
            if ($item -is [IO.DirectoryInfo] -and (Get-IisLogSiteContext $item.FullName $SiteLogConfiguration)) {
                $null = $selectedSiteRoots.Add($item.FullName.TrimEnd('\', '/'))
            }
        }
    }
    $filesWithFindings = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $correlation = @{ Records = [Collections.Generic.List[object]]::new(); Omitted = 0L }
    # Canonical reason phrases documented by Microsoft for HTTP Server API error logs.
    $knownHttpErrorReasons = @{}
    foreach ($reason in @(
        'AppOffline', 'AppPoolTimer', 'AppShutdown', 'BadRequest', 'Connection_Abandoned_By_AppPool',
        'Connection_Dropped', 'ConnLimit', 'Disabled', 'EntityTooLarge', 'FieldLength', 'Forbidden',
        'Header', 'Hostname', 'Internal', 'Invalid_CR/LF', 'LengthRequired', 'N/A', 'N/I', 'Number',
        'Precondition', 'QueueFull', 'RequestLength', 'Timer_AppPool', 'Timer_ConnectionIdle',
        'Timer_EntityBody', 'Timer_HeaderWait', 'Timer_MinBytesPerSecond', 'Timer_Response',
        'URL', 'URL_Length', 'Verb', 'Version_N/S'
    )) {
        $knownHttpErrorReasons[$reason] = $reason
    }
    foreach ($path in $LogPath) {
        $root = [pscustomobject]@{
            Path = $path
            SiteContext = $null
            SiteScopeNotes = [Collections.Generic.List[string]]::new()
            Status = 'UnableToAssess'
            FilesFound = 0L
            FilesRead = 0L
            FilesFailed = 0L
            UnsupportedFiles = 0L
            SkippedArchivedFiles = 0L
            DuplicateFiles = 0L
            FilesWithFindings = 0L
            MatchingRecords = 0L
            RecordsInWindow = 0L
            Sources = @()
            FirstRecordUtc = $null
            LastRecordUtc = $null
            IisRecordsInWindow = 0L
            IisRecordsWithoutUsernameField = 0L
            IisRecordsWithoutPath = 0L
            IisRecordsWithoutStatus = 0L
            RecordsOutsideWindow = 0L
            RecordsWithoutPath = 0L
            RecordsWithoutStatus = 0L
            RecordsWithoutProtocol = 0L
            MalformedRows = 0L
            UnsupportedRows = 0L
            UnreadableDirectories = 0L
            SkippedReparsePoints = 0L
            Caveats = [Collections.Generic.List[string]]::new()
        }
        $coverage.Add($root)
        try {
            $directory = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        }
        catch [System.Management.Automation.ItemNotFoundException] {
            $root.Caveats.Add('Log directory does not exist.')
            continue
        }
        catch {
            $root.Caveats.Add('Log directory could not be inspected.')
            continue
        }

        if ($directory -isnot [IO.DirectoryInfo]) {
            $root.Caveats.Add('The supplied path is not a file-system directory.')
            continue
        }
        $root.Path = $directory.FullName
        if (-not $processedRoots.Add($directory.FullName)) {
            $root.Status = 'DuplicateRoot'
            $root.Caveats.Add('This directory was listed previously.')
            continue
        }

        $root.SiteContext = Get-IisLogSiteContext $directory.FullName $SiteLogConfiguration
        $separateSiteRoots = 0
        $sourceCounts = [ordered]@{}
        foreach ($sourceName in 'IIS', 'HTTPERR') {
            $sourceCounts[$sourceName] = [pscustomobject]@{
                Source = $sourceName
                RecordsInWindow = 0L
                RecordsWithoutPath = 0L
                MatchingRecords = 0L
                RuleMatches = [ordered]@{}
                MissingPathReasons = @{}
            }
        }
        $pending = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
        $pending.Push($directory)
        while ($pending.Count -gt 0) {
            $nextDirectory = $pending.Pop()
            if ($nextDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                $root.SkippedReparsePoints += 1
                continue
            }
            $listingErrors = @()
            $entries = @(Get-ChildItem -LiteralPath $nextDirectory.FullName -Force -ErrorAction SilentlyContinue -ErrorVariable listingErrors)
            if ($listingErrors.Count -gt 0) {
                $root.UnreadableDirectories += 1
            }
            foreach ($file in $entries) {
                if ($file -is [IO.DirectoryInfo]) {
                    if ($selectedSiteRoots.Contains($file.FullName)) {
                        $separateSiteRoots++
                        continue
                    }
                    $pending.Push($file)
                    continue
                }
                $isNamedTextLog = $file.Name -match '^(?:(?:u_ex|u_extend|extend|ex|inetsv|in|ncsa|nc)[0-9][\w.-]*|httperr(?:[0-9][\w.-]*)?)\.log(?:\..+)?$'
                $isNamedBinaryLog = $file.Name -match '^raw[0-9][\w.-]*\.ibl(?:\..+)?$'
                if (-not ($isNamedTextLog -or $isNamedBinaryLog)) {
                    continue
                }
                $root.FilesFound += 1
                if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    $root.SkippedReparsePoints += 1
                    continue
                }
                if ($processedFiles.Contains($file.FullName)) {
                    $root.DuplicateFiles += 1
                    continue
                }
                $null = $processedFiles.Add($file.FullName)
                if (($isNamedTextLog -and $file.Extension -ne '.log') -or ($isNamedBinaryLog -and $file.Extension -ne '.ibl')) {
                    $root.SkippedArchivedFiles += 1
                    $root.UnsupportedFiles += 1
                    continue
                }
                if ($file.Name -match '^(?:inetsv|in|ncsa|nc)[0-9]' -or $isNamedBinaryLog) {
                    $root.UnsupportedFiles += 1
                    continue
                }
                if ($root.SiteContext -and -not [string]::Equals($file.DirectoryName, $root.SiteContext.Path, [StringComparison]::OrdinalIgnoreCase)) {
                    $root.SiteContext = $null
                    $root.SiteScopeNotes.Add('The scan includes logs from a subdirectory. These totals have no single verified site assignment.')
                }
                Read-IisAssessmentLog $file $root $rules $correlation $filesWithFindings $StartUtc $EndUtc $sourceCounts $knownHttpErrorReasons
            }
        }

        if ($separateSiteRoots) {
            $root.SiteScopeNotes.Add("Nested site directories assessed separately: $separateSiteRoots.")
        }
        $root.Sources = @(foreach ($sourceCount in $sourceCounts.Values) {
            if ($sourceCount.RecordsInWindow -gt 0) {
                $sourceCount.RuleMatches = @(foreach ($ruleCount in $sourceCount.RuleMatches.GetEnumerator()) {
                    [pscustomobject]@{ Rule = $ruleCount.Key; Count = $ruleCount.Value }
                })
                $sourceCount.MissingPathReasons = @(foreach ($entry in ($sourceCount.MissingPathReasons.GetEnumerator() | Sort-Object Key)) {
                    [pscustomobject]@{ Reason = $entry.Key; Count = $entry.Value }
                })
                $sourceCount
            }
        })

        if ($root.FilesFound -eq 0 -and $root.UnreadableDirectories -eq 0 -and $root.SkippedReparsePoints -eq 0) {
            $root.Status = 'NoLogs'
            $root.Caveats.Add('No recognized IIS or HTTPERR log files were found in accessible directories.')
        }
        elseif ($root.FilesFound -gt 0 -and $root.DuplicateFiles -eq $root.FilesFound -and
                $root.UnreadableDirectories -eq 0 -and $root.SkippedReparsePoints -eq 0) {
            $root.Status = 'OverlappingRoot'
            $root.Caveats.Add('Recognized files under this path were already included under another root.')
        }
        if ($root.FilesFailed -gt 0 -or $root.UnreadableDirectories -gt 0) {
            $root.Caveats.Add('Some recognized files or directories could not be read.')
        }
        if ($root.SkippedArchivedFiles -gt 0) {
            $root.Caveats.Add("Skipped $($root.SkippedArchivedFiles) files whose recognized log names have rotation or archive suffixes.")
        }
        if ($root.UnsupportedFiles -gt $root.SkippedArchivedFiles -or $root.UnsupportedRows -gt 0) {
            $root.Caveats.Add('Unsupported log files or sections lacked a supported format or UTC timestamp fields.')
        }
        if ($root.MalformedRows -gt 0) {
            $root.Caveats.Add('Some log lines had invalid timestamps or did not match their recorded fields.')
        }
        if ($root.SkippedReparsePoints -gt 0) {
            $root.Caveats.Add('Reparse points were skipped during enumeration.')
        }
        if ($root.RecordsInWindow -eq 0 -and $root.FilesRead -gt 0) {
            if ($root.Caveats.Count -eq 0 -and $root.DuplicateFiles -eq 0) {
                $root.Status = if ($root.RecordsOutsideWindow -gt 0) { 'NoRecordsInWindow' } else { 'NoLogRecords' }
            }
            $root.Caveats.Add('No usable timestamped records fell within the requested UTC window.')
        }
        if ($root.RecordsWithoutPath -gt 0 -or $root.RecordsWithoutStatus -gt 0) {
            $root.Caveats.Add('Some in-window records lacked a logged URI path or HTTP status.')
        }
        if ($root.IisRecordsWithoutUsernameField -gt 0) {
            $root.Caveats.Add('Some IIS records omit cs-username. The FormsPath rule cannot assess those records.')
        }
        if ($root.RecordsInWindow -gt 0) {
            $root.FirstRecordUtc = $root.FirstRecordUtc.ToString('o')
            $root.LastRecordUtc = $root.LastRecordUtc.ToString('o')
            $root.Status = 'Scanned'
            if ($root.Caveats.Count -gt 0) {
                $root.Status = 'Partial'
            }
        }
        $root.Caveats = $root.Caveats.ToArray()
    }

    $latestShortName404 = @{}
    $olderShortName404 = @{}
    foreach ($record in ($correlation.Records | Sort-Object Timestamp, File, Line)) {
        $previous = $latestShortName404[$record.Key]
        if ($record.Status -eq 404) {
            if ($null -ne $previous -and $previous.Timestamp -lt $record.Timestamp) {
                $olderShortName404[$record.Key] = $previous
            }
            $latestShortName404[$record.Key] = $record
            continue
        }
        if ($null -ne $previous -and $previous.Timestamp -eq $record.Timestamp -and $previous.File -ne $record.File) {
            # Across files, equal timestamps cannot establish the order of the requests.
            $previous = $olderShortName404[$record.Key]
        }
        if ($null -ne $previous -and ($record.Timestamp - $previous.Timestamp).TotalMinutes -le 5) {
            Add-IisLogFinding $rules.ShortNameSequence $record.Timestamp $record.File $record.Line ([pscustomobject]@{
                TimestampUtc = $previous.Timestamp.ToString('o')
                File = $previous.File
                Line = $previous.Line
            })
        }
    }
    if ($correlation.Omitted -gt 0) {
        $caveats.Add("Correlation considered the first 100000 candidate records. $($correlation.Omitted) candidates were omitted.")
    }
    if ($coverage.Count -eq 0) {
        $caveats.Add('No log directories were selected.')
    }
    else {
        $caveats.Add('File collection uses recognized IIS and HTTPERR filename patterns. Logs with other names may be outside this scan.')
    }
    if (($coverage | Measure-Object -Property RecordsWithoutProtocol -Sum).Sum -gt 0) {
        $caveats.Add('For potential HTTP.sys partial-content leads, records without a protocol version could not be verified as HTTP/2 or HTTP/3.')
    }
    $caveats.Add('Results reflect available files, retained records and logged fields. They cannot establish whether a vulnerability was exploited.')

    $allRecords = [long](($coverage | Measure-Object -Property RecordsInWindow -Sum).Sum)
    $iisRecords = [long](($coverage | Measure-Object -Property IisRecordsInWindow -Sum).Sum)
    $allWithoutPath = [long](($coverage | Measure-Object -Property RecordsWithoutPath -Sum).Sum)
    $allWithoutStatus = [long](($coverage | Measure-Object -Property RecordsWithoutStatus -Sum).Sum)
    $iisWithoutPath = [long](($coverage | Measure-Object -Property IisRecordsWithoutPath -Sum).Sum)
    $iisWithoutStatus = [long](($coverage | Measure-Object -Property IisRecordsWithoutStatus -Sum).Sum)
    foreach ($finding in $rules.Values) {
        $expected = $allRecords
        $source = 'IIS and HTTPERR'
        $withoutPath = $allWithoutPath
        $withoutStatus = $allWithoutStatus
        if ($finding.Rule -in 'FormsPath','ShortNameSequence') {
            $expected = $iisRecords
            $source = 'IIS'
            $withoutPath = $iisWithoutPath
            $withoutStatus = $iisWithoutStatus
        }
        if ($finding.Rule -eq 'NemesIis') { $withoutStatus = 0L }
        $finding.IneligibleRecords = $expected - $finding.EligibleRecords
        $missing = [ordered]@{ 'cs-uri-stem or cs-uri' = $withoutPath; 'sc-status' = $withoutStatus }
        # Path and status are tested first. Any later missing field accounts for the remaining rows.
        $remaining = $finding.IneligibleRecords - $withoutPath - $withoutStatus
        if ($finding.Rule -eq 'FormsPath') { $missing['cs-username'] = $remaining }
        if ($finding.Rule -eq 'ShortNameSequence') { $missing['c-ip'] = $remaining }
        $finding.MissingFields = @(foreach ($field in $missing.GetEnumerator()) {
            if ($field.Value -gt 0) { [pscustomobject]@{ Field = $field.Key; Records = $field.Value } }
        })

        if ($finding.EligibleRecords -gt 0) {
            $finding.Status = if ($finding.IneligibleRecords -gt 0) { 'Partial' } else { 'Scanned' }
        }
        $finding.CoverageExplanation = if ($expected -eq 0) {
            "No parsed $source records were available in the UTC window."
        } elseif ($finding.EligibleRecords -eq 0) {
            "Every parsed $source record in the UTC window lacked a required field or usable value."
        } elseif ($finding.IneligibleRecords -gt 0) {
            "Some parsed $source records in the UTC window lacked a required field or usable value."
        } else {
            "All parsed $source records in the UTC window had the required fields and values."
        }
        if ($finding.ContextOnly -and $correlation.Omitted -gt 0) {
            $finding.Status = 'Partial'
            $finding.CoverageExplanation += " The sequence check reached its limit and omitted $($correlation.Omitted) candidate records."
        }

        $finding.Result = if ($finding.EligibleRecords -eq 0) {
            'Unable to assess any in-window records.'
        } elseif ($finding.ContextOnly) {
            if ($finding.Count -gt 0) { "Contextual sequences: $($finding.Count)" }
            else { 'No sequence observed in the records correlated.' }
        } elseif ($finding.Count -gt 0) {
            "Rule matches: $($finding.Count)"
        } else {
            'No matches in eligible records.'
        }
        $finding.Examples = $finding.Examples.ToArray()
    }

    [pscustomobject]@{
        Coverage = $coverage.ToArray()
        Findings = @($rules.Values)
        Caveats = $caveats.ToArray()
    }
}
#endregion

#region Windows event analysis
# Local Windows event corroboration. Report locators only, never raw event data.
function Get-IisEventSignal {
    param([string]$Source, [hashtable]$Fields, [ref]$Observed)

    if ($Source -eq 'Defender') {
        $threat = [string]$Fields['Threat Name']
        if ($threat -match 'IISMemLeak|NemesIIS|IISNemes|CVE-2026-(105519|142748|145705)') {
            if ($Observed) { $Observed.Value = "Defender threat name contained $($Matches[0])." }
            return 'Defender detection naming an IIS threat or one of the assessed CVEs'
        }
        if ([string]$Fields['Process Name'] -match '(?:^|[\\/])w3wp\.exe$') {
            if ($Observed) { $Observed.Value = 'Defender recorded w3wp.exe as the process.' }
            return 'Defender malware detection involving the IIS worker process'
        }
        return
    }

    if ($Source -eq 'Security') {
        $parent = [string]$Fields['ParentProcessName']
        $child = [string]$Fields['NewProcessName']
    } else {
        $parent = [string]$Fields['ParentImage']
        $child = [string]$Fields['Image']
    }
    if ($parent -match '(?:^|[\\/])w3wp\.exe$' -and
        $child -match '(?:^|[\\/])(cmd|powershell|pwsh|cscript|wscript|mshta|rundll32|regsvr32|certutil)\.exe$') {
        if ($Observed) { $Observed.Value = "Recorded process pair: w3wp.exe -> $($Matches[1].ToLowerInvariant()).exe." }
        return 'IIS worker launched a shell, script host or administrative utility'
    }
}

function Get-IisEventAssessment {
    param([datetime]$StartUtc, [datetime]$EndUtc, [switch]$AllRetained, [switch]$IncludeAdfs)

    $StartUtc = ConvertTo-IisUtc $StartUtc
    $EndUtc = ConvertTo-IisUtc $EndUtc
    if ($StartUtc -gt $EndUtc) {
        throw 'The assessment start time must be earlier than or equal to its end time.'
    }

    $sources = @(
        @{ Name = 'Security'; Channel = 'Security'; Provider = 'Microsoft-Windows-Security-Auditing'; Id = 4688 }
        @{ Name = 'Sysmon'; Channel = 'Microsoft-Windows-Sysmon/Operational'; Provider = 'Microsoft-Windows-Sysmon'; Id = 1 }
        @{ Name = 'Defender'; Channel = 'Microsoft-Windows-Windows Defender/Operational'; Provider = 'Microsoft-Windows-Windows Defender'; Id = 1116 }
    )
    if ($IncludeAdfs) {
        # The provider and event ID establish these observations without reading claims or identities.
        $auditRules = @{
            515 = @{ Label = 'Correct password during extranet lockout'; Reason = 'A correct password reached AD FS for an account already in lockout. Verify the attempt with the account owner. The event alone cannot establish who supplied the password or whether a token was issued.' }
            512 = @{ Label = 'Sign-in attempt allowed during lockout'; Reason = 'AD FS recorded that configuration allowed an attempt for an account in lockout. Verify whether the configured lockout mode was intended. The eventual sign-in outcome is unknown.' }
            516 = @{ Label = 'Extranet bad-password threshold reached'; Reason = 'AD FS recorded a lockout after repeated bad passwords. Possible causes include password guessing, user retries or a client using stale credentials.' }
            1210 = @{ Label = 'Extranet lockout recorded'; Reason = 'AD FS recorded an extranet lockout event. Check whether the account owner recognizes the activity. Log-only mode can generate this event.' }
            1203 = @{ Label = 'Fresh credential validation failed' }
        }
        $sources += @(
            @{ Name = 'AdfsAudit'; Channel = 'Security'; Provider = 'AD FS Auditing'; Id = [int[]]@($auditRules.Keys | Sort-Object); Rules = $auditRules }
            @{ Name = 'AdfsAdmin'; Channel = 'AD FS/Admin'; Provider = 'AD FS'; Id = @(364); Rules = @{ 364 = @{ Label = 'Passive federation request failed' } } }
        )
    }
    $findings = [System.Collections.Generic.List[object]]::new()
    $coverage = foreach ($source in $sources) {
        $row = [ordered]@{
            Channel = $source.Channel; Provider = $source.Provider; EventId = $source.Id; Status = 'Unreadable'
            OldestRetainedUtc = $null; Reviewed = [long]0; MissingFields = [long]0
            MatchingEvents = [long]0; Notes = ''
        }
        $notes = [System.Collections.Generic.List[string]]::new()
        $signals = @{}
        if ($source['Rules']) {
            $row.EventCounts = @(foreach ($id in $source.Id) {
                [pscustomobject]@{ EventId = $id; Label = $source.Rules[$id].Label; Count = [long]0; ContextOnly = -not $source.Rules[$id]['Reason'] }
            })
            $byId = @{}
            foreach ($counter in $row.EventCounts) { $byId[$counter.EventId] = $counter }
        }
        $withoutTimestamp = 0L
        try {
            $channel = Get-WinEvent -ListLog $source.Channel -ErrorAction Stop
            if (-not $channel.IsEnabled) { $notes.Add('Channel is currently disabled.') }
            if ($channel.RecordCount -gt 0) {
                $oldest = Get-WinEvent -LogName $source.Channel -Oldest -MaxEvents 1 -ErrorAction Stop
                try {
                    $firstUtc = $oldest.TimeCreated.ToUniversalTime()
                    $row.OldestRetainedUtc = $firstUtc.ToString('o')
                    if (-not $AllRetained -and $firstUtc -gt $StartUtc) { $notes.Add('Retained history starts within or after the requested window.') }
                } finally { $oldest.Dispose() }
            }
            $filter = @{
                LogName = $source.Channel; ProviderName = $source.Provider; Id = $source.Id
                EndTime = $EndUtc
            }
            if (-not $AllRetained) { $filter.StartTime = $StartUtc }
            try {
                Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | ForEach-Object {
                    $record = $_
                    try {
                        if ($null -eq $record.TimeCreated) {
                            $withoutTimestamp++
                            return
                        }
                        # Enforce the exclusive end of the report window before counting returned events.
                        $timestamp = $record.TimeCreated.ToUniversalTime()
                        if ($timestamp -lt $StartUtc -or $timestamp -ge $EndUtc) { return }
                        $observed = ''
                        if ($source['Rules']) {
                            $eventId = [int]$record.Id
                            if ($record.ProviderName -ne $source.Provider -or $record.LogName -ne $source.Channel -or -not $byId.ContainsKey($eventId)) { return }
                            $row.Reviewed++
                            $byId[$eventId].Count++
                            $rule = $source.Rules[$eventId]
                            if (-not $rule['Reason']) { return }
                            $observed = $rule.Reason
                            $signal = $rule.Label
                        } else {
                            $eventId = $source.Id
                            $row.Reviewed++
                            $data = @{}
                            $xml = [xml]$record.ToXml()
                            foreach ($field in $xml.Event.EventData.Data) {
                                if ($null -ne $field) { $data[$field.GetAttribute('Name')] = $field.InnerText }
                            }
                            $required = switch ($source.Name) {
                                Security { 'ParentProcessName'; 'NewProcessName' }
                                Sysmon   { 'ParentImage'; 'Image' }
                                Defender { 'Threat Name' }
                            }
                            foreach ($name in $required) {
                                if ([string]::IsNullOrWhiteSpace($data[$name]) -or $data[$name] -eq '-') {
                                    $row.MissingFields++
                                    break
                                }
                            }
                            $signal = Get-IisEventSignal $source.Name $data ([ref]$observed)
                        }
                        if ($signal) {
                            $row.MatchingEvents++
                            if (-not $signals.ContainsKey($signal)) {
                                $signals[$signal] = [pscustomobject]@{
                                    Source = $source.Channel; Provider = $source.Provider; Signal = $signal; Count = [long]0
                                    PriorityReview = $source.Name -eq 'AdfsAudit' -and $eventId -eq 515
                                    Examples = [System.Collections.Generic.List[string]]::new()
                                    RecordEvidence = [System.Collections.Generic.List[object]]::new()
                                }
                            }
                            $finding = $signals[$signal]
                            $finding.Count++
                            if ($finding.Examples.Count -lt 3) {
                                $finding.Examples.Add(('{0:u} record {1}' -f $timestamp, $record.RecordId))
                                $finding.RecordEvidence.Add([pscustomobject]@{
                                    TimestampUtc = $timestamp.ToString('o'); EventId = $eventId; RecordId = $record.RecordId
                                    Observed = $observed
                                })
                            }
                        }
                    } finally { $record.Dispose() }
                }
            } catch {
                if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            }
            if ($withoutTimestamp) { $notes.Add("Candidate events skipped for missing timestamps ($withoutTimestamp).") }
            if ($row.MissingFields) { $notes.Add('Some events lacked fields needed for attribution.') }
            if ($row.Reviewed -eq 0) {
                $row.Status = 'No candidate events'
                $notes.Add('Verify audit policy, collection and retention for this period.')
            } elseif ($notes.Count) {
                $row.Status = 'Partial'
            } else {
                $row.Status = 'Scanned'
            }
        } catch {
            if ($row.Reviewed) { $row.Status = 'Partial' }
            $errorKind = if ($source['Rules']) { $_.CategoryInfo.Category } else { $_.FullyQualifiedErrorId }
            $notes.Add(('Channel/query unavailable ({0}). Check installation, permissions and event-log access.' -f $errorKind))
        }
        foreach ($finding in $signals.Values) { $findings.Add($finding) }
        $row.Notes = $notes -join ' '
        [pscustomobject]$row
    }
    [pscustomobject]@{ Coverage = @($coverage); Findings = $findings.ToArray() }
}
#endregion

function Add-IisNearbyEventEvidence ($FileFindings, $EventFindings) {
    # Compare only the bounded examples already retained in the report.
    foreach ($rule in $FileFindings) {
        if ($rule.ContextOnly) { continue }
        foreach ($request in $rule.Examples) {
            $requestTime = [datetimeoffset]::Parse($request.TimestampUtc, [Globalization.CultureInfo]::InvariantCulture)
            $nearby = @(foreach ($signal in $EventFindings) {
                # Federation lockouts do not identify an IIS request or application.
                if ($signal.PSObject.Properties['Provider'] -and $signal.Provider -eq 'AD FS Auditing') { continue }
                foreach ($event in $signal.RecordEvidence) {
                    $eventTime = [datetimeoffset]::Parse($event.TimestampUtc, [Globalization.CultureInfo]::InvariantCulture)
                    $offset = ($eventTime - $requestTime).TotalSeconds
                    if ([Math]::Abs($offset) -le 300) {
                        [pscustomobject]@{
                            Channel = $signal.Source; EventId = $event.EventId; RecordId = $event.RecordId
                            TimestampUtc = $event.TimestampUtc; SecondsFromRequest = $offset; Observed = $event.Observed
                        }
                    }
                }
            })
            $request | Add-Member -NotePropertyName NearbyHostEventExamples -NotePropertyValue $nearby
        }
    }
}

function Format-IisDirectoryStatus ([string]$Status) {
    switch ($Status) {
        NoLogs            { 'No logs - no evidence' }
        NoLogRecords      { 'Empty logs - no evidence' }
        NoRecordsInWindow { 'No records in the selected window' }
        default           { $Status }
    }
}

function Format-IisAdfsEventCounts ($Channel) {
    ($Channel.EventCounts | ForEach-Object {
        $scope = if ($_.ContextOnly) { ' (context only)' }
        "ID $($_.EventId) $($_.Label)${scope}: $($_.Count)"
    }) -join ' | '
}

function Format-IisSiteContext ($Site) {
    if ($null -eq $Site) { return }
    $description = "Current IIS configuration: site $($Site.SiteId) ($($Site.SiteName)), configured applications: $($Site.ApplicationCount)"
    if ($Site.ApplicationPools.Count) { $description += "; application pools: $($Site.ApplicationPools -join ', ')" }
    if (-not $Site.ApplicationPoolsComplete) { $description += ' (pool inventory incomplete)' }
    $description
}

function Format-IisSourceObservation ($Source) {
    "$($Source.Source) | In-window records: $($Source.RecordsInWindow) | Without a usable request path: $($Source.RecordsWithoutPath) | Direct matching records: $($Source.MatchingRecords)"
    if ($Source.RuleMatches.Count) {
        '  Matched rules (a record can match several): ' + (($Source.RuleMatches | ForEach-Object { "$($_.Rule) ($($_.Count))" }) -join ', ')
    }
    if ($Source.MissingPathReasons.Count) {
        '  HTTPERR reasons recorded on rows without a path: ' + (($Source.MissingPathReasons | ForEach-Object { "$($_.Reason) ($($_.Count))" }) -join ', ')
    }
}

function Format-IisRestartDetails ($Restart) {
    if ($null -eq $Restart) { return }
    "Restart check: $($Restart.Status)"
    foreach ($marker in $Restart.PendingIndicators) { "Pending indicator: $marker" }
    foreach ($marker in $Restart.UnreadableIndicators) { "Could not read: $marker" }
    if ($Restart.PSObject.Properties['Reason'] -and $Restart.Reason) { $Restart.Reason }
    if ($Restart.PSObject.Properties['NextStep'] -and $Restart.NextStep) { $Restart.NextStep }
}

#region Standalone HTML rendering
function ConvertTo-IisAssessmentHtml {
    [CmdletBinding()]
    param([Parameter(Mandatory)][pscustomobject]$Report)

    $html = [System.Text.StringBuilder]::new()

    function Encode-IisHtml {
        param($Value)
        [System.Net.WebUtility]::HtmlEncode([string]$Value)
    }

    function Add-IisHtml {
        param([string]$Markup)
        $null = $html.AppendLine($Markup)
    }

    function Get-IisHtmlAdvisoryLink {
        param([string]$Id)
        $label = Encode-IisHtml $Id
        if ($Id -cmatch '\ACVE-[0-9]{4}-[0-9]{4,}\z') {
            return "<a href=`"https://msrc.microsoft.com/update-guide/vulnerability/$label`">$label</a>"
        }
        $label
    }

    function Get-IisHtmlBadge {
        param([string]$Status, [hashtable]$Labels)
        $style = $Labels[$Status]
        if ($null -eq $style) { $style = @('neutral', $Status) }
        "<span class=`"badge $($style[0])`">$(Encode-IisHtml $style[1])</span>"
    }

    function Get-IisHtmlFileLocator {
        param($Example)
        "<time>$(Encode-IisHtml $Example.TimestampUtc)</time> <code>$(Encode-IisHtml $Example.File)</code> <span>line $(Encode-IisHtml $Example.Line)</span>"
    }

    function Add-IisHtmlFileRuleDetails {
        param($Finding)
        $rule = Encode-IisHtml $Finding.Rule
        $eligible = Encode-IisHtml ($Finding.EligibleRecords.ToString('N0'))
        $ineligible = Encode-IisHtml ($Finding.IneligibleRecords.ToString('N0'))
        Add-IisHtml "<p class=`"counts`"><code>$rule</code> &middot; $eligible eligible records &middot; $ineligible ineligible records</p>"
        Add-IisHtml "<p>$(Encode-IisHtml $Finding.CoverageExplanation)</p>"
        $required = @($Finding.RequiredFields | ForEach-Object { "<code>$(Encode-IisHtml $_)</code>" })
        Add-IisHtml "<p class=`"minor`"><strong>Required log fields</strong> $($required -join ', ')</p>"
        if ($Finding.MissingFields.Count) {
            $missing = @($Finding.MissingFields | ForEach-Object { "<code>$(Encode-IisHtml $_.Field)</code> ($(Encode-IisHtml ($_.Records.ToString('N0'))))" })
            Add-IisHtml "<p class=`"minor`"><strong>First missing or unusable field</strong> $($missing -join ', ')</p>"
        }
        Add-IisHtml "<p><strong>What a match would mean</strong> $(Encode-IisHtml $Finding.WhyItMatters)</p>"
        Add-IisHtml "<p class=`"minor`">$(Encode-IisHtml $Finding.Caveat)</p>"
        Add-IisHtml "<p><strong>Follow-up</strong> $(Encode-IisHtml $Finding.FollowUp)</p>"
    }

    $patchLabels = @{
        BelowFix = @('urgent', 'Below fix')
        PendingRestart = @('attention', 'Restart pending')
        Unknown = @('attention', 'Unknown')
        NotInCatalog = @('attention', 'Outside catalog')
        NotListedAffected = @('neutral', 'Not listed as affected')
        Fixed = @('good', 'Fixed')
        NotInstalled = @('neutral', 'Component absent')
    }
    $coverageLabels = @{
        Scanned = @('good', 'Scanned')
        Partial = @('attention', 'Partial')
        UnableToAssess = @('attention', 'Unable to assess')
        NoLogs = @('neutral', (Format-IisDirectoryStatus NoLogs))
        NoLogRecords = @('neutral', (Format-IisDirectoryStatus NoLogRecords))
        NoRecordsInWindow = @('neutral', (Format-IisDirectoryStatus NoRecordsInWindow))
        Unreadable = @('attention', 'Unavailable')
        'No candidate events' = @('attention', 'No candidate events')
        DuplicateRoot = @('neutral', 'Duplicate directory')
        OverlappingRoot = @('neutral', 'Overlapping directory')
    }
    $patches = @($Report.Patches | Where-Object { $null -ne $_ })
    $fileCoverage = @($Report.FileLogs.Coverage | Where-Object { $null -ne $_ })
    $eventCoverage = @($Report.EventLogs.Coverage | Where-Object { $null -ne $_ })
    $fileFindings = @($Report.FileLogs.Findings | Where-Object { $null -ne $_ })
    $eventFindings = @($Report.EventLogs.Findings | Where-Object { $null -ne $_ })

    $belowFix = @($patches | Where-Object Status -eq 'BelowFix').Count
    $pendingRestart = @($patches | Where-Object Status -eq 'PendingRestart').Count
    $unresolved = @($patches | Where-Object { $_.Status -notin 'BelowFix','PendingRestart','Fixed','NotInstalled','NotListedAffected' }).Count
    $fixed = @($patches | Where-Object Status -eq 'Fixed').Count
    $absent = @($patches | Where-Object Status -eq 'NotInstalled').Count
    $outsideAffectedList = @($patches | Where-Object Status -eq 'NotListedAffected').Count
    $fileTotal = [long]$Report.TriageCounts.MatchingFileRecords
    $eventTotal = [long]$Report.TriageCounts.MatchingEvents
    $filesWithFindings = Encode-IisHtml $Report.TriageCounts.FilesWithFindings
    $eventChannelsWithFindings = Encode-IisHtml $Report.TriageCounts.EventChannelsWithFindings
    $filesRead = Encode-IisHtml $Report.TriageCounts.FilesRead
    $patchTone = if ($belowFix) { 'urgent' } elseif ($pendingRestart -or $unresolved -or -not $patches.Count) { 'attention' } else { 'good' }
    $fileTone = if ($fileTotal) { 'attention' } else { 'neutral' }
    $eventTone = if (-not $eventTotal) { 'neutral' }
        elseif (@($eventFindings | Where-Object { -not $_.PSObject.Properties['Provider'] -or $_.Provider -ne 'AD FS Auditing' -or ($_.PSObject.Properties['PriorityReview'] -and $_.PriorityReview) }).Count) { 'urgent' }
        else { 'attention' }
    $privilege = if ($Report.Elevated) { 'Elevated collection' } else { 'Limited privileges' }

    $fileEligible = @($fileFindings | Where-Object { -not $_.ContextOnly -and $_.EligibleRecords -gt 0 }).Count -gt 0
    $fileGaps = -not $fileCoverage.Count -or -not $fileFindings.Count -or
        @($fileCoverage | Where-Object { $_.Status -notin 'Scanned','DuplicateRoot','OverlappingRoot' }).Count -gt 0 -or
        @($fileFindings | Where-Object Status -ne 'Scanned').Count -gt 0
    $eventEligible = @($eventCoverage | Where-Object {
        $_.Reviewed -gt $_.MissingFields -and (-not $_.PSObject.Properties['EventCounts'] -or $_.MatchingEvents -gt 0)
    }).Count -gt 0
    $eventGaps = -not $eventCoverage.Count -or
        @($eventCoverage | Where-Object { $_.Status -ne 'Scanned' -or $_.MissingFields -gt 0 -or $_.Notes }).Count -gt 0

    $fileSummary = if ($fileTotal) { "Files with matches: $filesWithFindings." }
        elseif ($fileEligible) { 'No matches in eligible records.' } else { 'No eligible file-log telemetry available.' }
    $eventSummary = if ($eventTotal) { "Channels with matches: $eventChannelsWithFindings." }
        elseif ($eventEligible) { 'No matches in assessable events.' } else { 'No assessable endpoint events available.' }
    if ($fileGaps) { $fileSummary += ' See file coverage gaps.' }
    if ($eventGaps) { $eventSummary += ' See event coverage gaps.' }
    if (@($fileCoverage | Where-Object { $_.RecordsWithoutProtocol -gt 0 }).Count) {
        $fileSummary += ' Some records lack protocol versions.'
    }
    $discoverySummary = if ($Report.DiscoveryNotes.Count) {
        '<p class="scope-note"><a href="#host">Review log discovery warnings</a> when judging which directories were available.</p>'
    }

    $computer = Encode-IisHtml $Report.Computer
    $start = Encode-IisHtml $Report.StartUtc
    if ($Report.WindowMode -eq 'AllRetained') { $start = 'earliest available' }
    $end = Encode-IisHtml $Report.EndUtc
    $patchCount = Encode-IisHtml $patches.Count
    $belowFix = Encode-IisHtml $belowFix
    $pendingRestart = Encode-IisHtml $pendingRestart
    $unresolved = Encode-IisHtml $unresolved
    $fixed = Encode-IisHtml $fixed
    $absent = Encode-IisHtml $absent

    Add-IisHtml @"
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>IIScream security assessment | $computer</title>
<style>
:root {
  color-scheme: light;
  --page: #edf2f7; --paper: #fff; --ink: #142638; --muted: #46596c;
  --edge: #cdd8e3; --header: #15293d; --link: #075d92; --soft: #f3f7fa;
  --urgent: #922f25; --urgent-bg: #fbe9e6; --attention: #754600; --attention-bg: #fff0d6;
  --neutral: #355069; --neutral-bg: #e8f0f7; --good: #215940; --good-bg: #e5f2ea;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink); font: 15px/1.53 "Segoe UI", Arial, sans-serif; }
header { background: var(--header); color: white; border-bottom: 4px solid #377f9e; }
.wrap { width: min(1120px, calc(100% - 48px)); margin-inline: auto; }
header .wrap { padding-block: 34px 32px; }
h1, h2, h3, p { margin: 0; }
h1 { font-size: clamp(29px, 5vw, 46px); line-height: 1.12; letter-spacing: -.025em; }
h2 { font-size: 24px; line-height: 1.2; margin-bottom: 10px; }
h3 { font-size: 17px; line-height: 1.35; }
p + p { margin-top: 6px; }
a { color: var(--link); text-underline-offset: .19em; }
a:focus-visible { outline: 2px solid var(--link); outline-offset: 3px; }
main { padding-block: 22px 40px; }
section { margin-bottom: 18px; }
.host { color: #b9d8e6; margin-bottom: 7px; font-size: 16px; }
.scope { display: flex; flex-wrap: wrap; gap: 5px 16px; margin-top: 12px; color: #e5edf5; }
.scope time { display: inline-block; }
.scope .divider { color: #b9d8e6; }
.host, time, code, .panel { overflow-wrap: anywhere; }
nav { display: flex; gap: 7px 19px; flex-wrap: wrap; margin-bottom: 15px; }
nav a { font-weight: 600; }
.summary, .pair { display: grid; gap: 12px; }
.summary { grid-template-columns: repeat(3, minmax(0, 1fr)); margin-bottom: 12px; }
.pair { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.metric, .panel { background: var(--paper); border: 1px solid var(--edge); border-radius: 9px; }
.metric { padding: 14px 16px 13px; border-top: 4px solid var(--tone); }
.metric h3 { font-size: 15px; color: var(--muted); }
.metric p { margin-top: 4px; }
.metric .number { display: inline-block; font-size: 31px; font-weight: 700; line-height: 1.1; color: var(--tone); }
.scope-note { color: var(--muted); }
.panel { padding: 19px; }
.panel > .intro { color: var(--muted); margin: 0 0 12px; }
.stack > * + * { margin-top: 10px; }
.urgent { --tone: var(--urgent); --tint: var(--urgent-bg); }
.attention { --tone: var(--attention); --tint: var(--attention-bg); }
.neutral { --tone: var(--neutral); --tint: var(--neutral-bg); }
.good { --tone: var(--good); --tint: var(--good-bg); }
.badge { display: inline-block; background: var(--tint); color: var(--tone); padding: 2px 8px; border-radius: 4px; font-weight: 650; font-size: 13px; }
.entry { border: 1px solid var(--edge); padding: 10px 12px; border-radius: 6px; }
.entry-top { display: flex; align-items: baseline; flex-wrap: wrap; gap: 5px 12px; justify-content: space-between; margin-bottom: 5px; }
.entry-top h3 span { font-size: 13px; font-weight: 500; color: var(--muted); }
.entry strong { color: var(--ink); }
.minor { color: var(--muted); font-size: 14px; }
.update-links { display: flex; flex-wrap: wrap; gap: 3px 10px; margin-bottom: 5px; }
.data-list { display: grid; grid-template-columns: minmax(0, 40%) minmax(0, 1fr); gap: 5px 12px; }
.data-list dt { color: var(--muted); }
.data-list dd { margin: 0; }
.zero-rules { padding-left: 0; list-style: none; }
.zero-rule { padding-block: 7px; border-bottom: 1px solid var(--edge); }
.zero-rule:last-child { border-bottom: 0; }
.zero-rule .entry-top { margin-bottom: 1px; }
ul, ol { padding-left: 22px; margin-block: 6px 0; }
li + li { margin-top: 5px; }
code { color: inherit; font: .9em Consolas, monospace; }
.locators { font-size: 14px; }
.counts { color: var(--muted); font-size: 14px; }
.locator-related { display: block; margin-top: 2px; color: var(--muted); }
@media (max-width: 720px) {
  .wrap { width: calc(100% - 26px); }
  header .wrap { padding-block: 22px; }
  .summary, .pair { grid-template-columns: 1fr; }
  .metric, .panel { padding: 12px; }
}
@media print {
  @page { margin: 13mm; }
  body, header { background: white; color: #111; font-size: 10pt; }
  .wrap { width: 100%; }
  header .wrap, main { padding-block: 8px; }
  header h1 { font-size: 25pt; }
  .host, .scope, .scope .divider { color: #222; }
  nav { display: none; }
  .summary { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .pair { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .metric, .entry, .zero-rule { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
  .panel { padding: 11px; }
  .badge { border: 1px solid var(--tone); }
}
</style>
</head>
<body>
<header>
  <div class="wrap">
    <p class="host">$computer</p>
    <h1>IIScream security assessment</h1>
    <div class="scope">
      <span>UTC window <time>$start</time> to <time>$end</time> (end exclusive)</span>
      <span class="divider" aria-hidden="true">/</span>
      <span>$privilege</span>
    </div>
  </div>
</header>
<main class="wrap">
  <section aria-label="Assessment overview">
    <nav aria-label="Report sections">
      <a href="#patches">Patch status</a>
      <a href="#signals">Forensic signals</a>
      <a href="#coverage">Log coverage</a>
      <a href="#actions">Actions</a>
      <a href="#host">Host context</a>
    </nav>
    <div class="summary">
      <article class="metric $patchTone"><h3>Components below fix</h3><span class="number">$belowFix</span><p>$pendingRestart restart pending &middot; $unresolved unresolved</p></article>
      <article class="metric $eventTone"><h3>Matching Windows events</h3><span class="number">$eventTotal</span><p>$eventSummary</p></article>
      <article class="metric $fileTone"><h3>Matching file-log records</h3><span class="number">$fileTotal</span><p>$fileSummary</p></article>
    </div>
    <p class="scope-note">Patch status describes local servicing evidence. Forensic matches are investigative leads. Interpret zero matches in light of available telemetry and retention.</p>
    $discoverySummary
  </section>
  <section class="panel" id="patches">
    <h2>Patch status</h2>
    <p class="intro">$patchCount component assessments &middot; $fixed fixed &middot; $absent absent &middot; $outsideAffectedList outside the affected-product list. Confirm the applicable Windows servicing branch and ASP.NET exposure on this host.</p>
    <div class="stack">
"@

    $patchOrder = @{ BelowFix = 0; PendingRestart = 1; Unknown = 2; NotInCatalog = 2; Fixed = 3; NotInstalled = 4; NotListedAffected = 4 }
    $orderedPatches = $patches | Sort-Object -Property @{ Expression = {
        $rank = $patchOrder[[string]$_.Status]
        if ($null -eq $rank) { 2 } else { $rank }
    } }, CVE, Component
    if (-not $patches.Count) { Add-IisHtml '<p>Patch inventory is unavailable.</p>' }
    foreach ($patch in $orderedPatches) {
        $advisory = Get-IisHtmlAdvisoryLink $patch.CVE
        $status = Get-IisHtmlBadge $patch.Status $patchLabels
        Add-IisHtml "<article class=`"entry`"><div class=`"entry-top`"><h3>$(Encode-IisHtml $patch.Component) <span>$advisory</span></h3>$status</div>"
        $updateLinks = foreach ($kb in (($patch.KB -join ',') -split '\s*,\s*' | Select-Object -Unique)) {
            if ($kb -cmatch '\AKB[0-9]+\z') {
                "<a href=`"https://support.microsoft.com/help/$(Encode-IisHtml $kb.Substring(2))`">$(Encode-IisHtml $kb)</a>"
            }
        }
        if ($updateLinks) { Add-IisHtml "<div class=`"update-links`">$($updateLinks -join ' ')</div>" }
        Add-IisHtml "<p><strong>Action</strong> $(Encode-IisHtml $patch.Action)</p>"
        Add-IisHtml "<p class=`"minor`">$(Encode-IisHtml $patch.Evidence)</p></article>"
    }

    Add-IisHtml @'
    </div>
  </section>
  <section class="panel" id="signals">
    <h2>Forensic signals</h2>
    <div class="stack">
'@
    if ($fileTotal -or $eventTotal) {
        Add-IisHtml "<p><strong>Observed matches in this window</strong> &middot; Direct file-log records: $fileTotal &middot; Windows events: $eventTotal. One activity can appear in both sources.</p>"
    } elseif ($fileEligible -or $eventEligible) {
        Add-IisHtml '<p><strong>No direct indicator matched in the assessable records.</strong> The sources below show which traffic and endpoint events contributed to this result.</p>'
    } else {
        Add-IisHtml '<p><strong>No assessable records for the direct checks.</strong> This window provides insufficient evidence for a finding.</p>'
    }
    foreach ($sourceGroup in @($fileCoverage | ForEach-Object { $_.Sources } | Where-Object { $_ } | Group-Object Source)) {
        $rows = ($sourceGroup.Group | Measure-Object RecordsInWindow -Sum).Sum
        $missing = ($sourceGroup.Group | Measure-Object RecordsWithoutPath -Sum).Sum
        $direct = ($sourceGroup.Group | Measure-Object MatchingRecords -Sum).Sum
        Add-IisHtml "<p><strong>$(Encode-IisHtml $sourceGroup.Name)</strong> &middot; records: $rows &middot; contributing directories: $($sourceGroup.Count) &middot; without a usable path: $missing &middot; direct matches: $direct</p>"
    }
    foreach ($patch in ($patches | Where-Object Status -eq 'NotListedAffected')) {
        Add-IisHtml "<p class=`"minor`">Current host: $(Encode-IisHtml $patch.Component) is outside the advisory's affected-product list for $(Get-IisHtmlAdvisoryLink $patch.CVE). Request counts describe the supplied logs.</p>"
    }
    $adfs = $Report.Services | Where-Object Service -eq 'adfssrv'
    if ($adfs -and $adfs.State -eq 'Unknown') {
        Add-IisHtml '<p>AD FS service detection was inconclusive. Federation logs were skipped.</p>'
    } elseif ($adfs -and $adfs.State -notin 'Not registered','') {
        Add-IisHtml "<p><strong>AD FS on this node</strong> &middot; service $(Encode-IisHtml $adfs.State). Lockout events are leads for investigation. Counts refer to records and may include several events for one account. Audit policy, lockout mode, version and retention affect visibility.</p>"
    }
    Add-IisHtml '<h3>Host event evidence</h3>'
    foreach ($channel in $eventCoverage) {
        $status = Get-IisHtmlBadge $channel.Status $coverageLabels
        if ($channel.PSObject.Properties['EventCounts'] -and $channel.EventCounts) {
            Add-IisHtml "<p><strong>$(Encode-IisHtml $channel.Provider) &middot; $(Encode-IisHtml $channel.Channel)</strong> $status &middot; reviewed: $($channel.Reviewed) &middot; flagged: $($channel.MatchingEvents)</p>"
            if ($channel.Reviewed) { Add-IisHtml "<p class=`"minor`">$(Encode-IisHtml (Format-IisAdfsEventCounts $channel))</p>" }
            if ($channel.Notes) { Add-IisHtml "<p class=`"minor`">$(Encode-IisHtml $channel.Notes)</p>" }
            continue
        }
        Add-IisHtml "<p><strong>$(Encode-IisHtml $channel.Channel)</strong> (event $(Encode-IisHtml $channel.EventId)) $status &middot; $(Encode-IisHtml $channel.Reviewed) reviewed &middot; $(Encode-IisHtml $channel.MissingFields) missing attribution fields &middot; $(Encode-IisHtml $channel.MatchingEvents) matched</p>"
    }
    if (-not $eventCoverage.Count) { Add-IisHtml "<p>$eventSummary</p>" }
    foreach ($finding in ($eventFindings | Sort-Object PriorityReview, Count -Descending)) {
        $provider = if ($finding.PSObject.Properties['Provider']) { $finding.Provider } else { '' }
        $priority = $finding.PSObject.Properties['PriorityReview'] -and $finding.PriorityReview
        $eventLabel = if ($priority) { 'Priority review &middot; Events' } else { 'Events' }
        $badge = if ($provider -eq 'AD FS Auditing' -and -not $priority) { 'attention' } else { 'urgent' }
        Add-IisHtml "<article class=`"entry`"><div class=`"entry-top`"><h3>$(Encode-IisHtml $finding.Signal)</h3><span class=`"badge $badge`">$eventLabel $(Encode-IisHtml $finding.Count)</span></div>"
        Add-IisHtml "<p class=`"minor`">$(Encode-IisHtml $finding.Source) &middot; $(Encode-IisHtml $provider) &middot; up to 3 event examples</p>"
        if ($finding.RecordEvidence.Count) {
            Add-IisHtml '<ul class="locators">'
            foreach ($item in $finding.RecordEvidence) {
                Add-IisHtml "<li>$(Encode-IisHtml $item.TimestampUtc) &middot; event $(Encode-IisHtml $item.EventId) &middot; record $(Encode-IisHtml $item.RecordId) &middot; $(Encode-IisHtml $item.Observed)</li>"
            }
            Add-IisHtml '</ul>'
        } elseif ($finding.Examples.Count) {
            Add-IisHtml '<ul class="locators">'
            foreach ($example in $finding.Examples) { Add-IisHtml "<li>$(Encode-IisHtml $example)</li>" }
            Add-IisHtml '</ul>'
        }
        Add-IisHtml '</article>'
    }

    foreach ($finding in ($fileFindings | Where-Object { $_.Count -gt 0 } | Sort-Object Count -Descending)) {
        $advisory = Get-IisHtmlAdvisoryLink $finding.CVE
        $status = Get-IisHtmlBadge $finding.Status $coverageLabels
        $status += if ($finding.ContextOnly) {
            " <span class=`"badge neutral`">Context $(Encode-IisHtml $finding.Count)</span>"
        } else {
            " <span class=`"badge attention`">Matches $(Encode-IisHtml $finding.Count)</span>"
        }
        Add-IisHtml "<article class=`"entry`"><div class=`"entry-top`"><h3>$(Encode-IisHtml $finding.Description) <span>$advisory</span></h3><div>$status</div></div>"
        Add-IisHtmlFileRuleDetails $finding
        if ($finding.Examples.Count) {
            Add-IisHtml '<ul class="locators">'
            foreach ($example in $finding.Examples) {
                $locator = Get-IisHtmlFileLocator $example
                if ($example.Observed) { $locator += " &middot; $(Encode-IisHtml $example.Observed)" }
                if ($null -ne $example.Related) {
                    $locator += " <span class=`"locator-related`">Earlier record $(Get-IisHtmlFileLocator $example.Related)</span>"
                }
                Add-IisHtml "<li>$locator"
                if ($example.NearbyHostEventExamples.Count) {
                    Add-IisHtml '<ul><li>Local event examples within five minutes of this request example. Times alone cannot establish the originating host, site or process.</li>'
                    foreach ($event in $example.NearbyHostEventExamples) {
                        Add-IisHtml "<li>$(Encode-IisHtml $event.TimestampUtc) &middot; $(Encode-IisHtml $event.Channel) ID $(Encode-IisHtml $event.EventId), record $(Encode-IisHtml $event.RecordId) &middot; $(Encode-IisHtml $event.Observed)</li>"
                    }
                    Add-IisHtml '</ul>'
                }
                Add-IisHtml '</li>'
            }
            Add-IisHtml '</ul>'
        }
        Add-IisHtml '</article>'
    }
    Add-IisHtml '<h3>Evidence by log directory</h3>'
    if (-not $fileCoverage.Count) { Add-IisHtml "<p>$fileSummary</p>" }
    foreach ($directory in $fileCoverage) {
        $status = Get-IisHtmlBadge $directory.Status $coverageLabels
        Add-IisHtml "<article class=`"entry`"><div class=`"entry-top`"><h3><code>$(Encode-IisHtml $directory.Path)</code></h3>$status</div>"
        if ($directory.SiteContext) {
            Add-IisHtml "<p>$(Encode-IisHtml (Format-IisSiteContext $directory.SiteContext))</p>"
        } elseif (@($directory.Sources | Where-Object Source -eq 'IIS').Count) {
            Add-IisHtml '<p class="minor">IIS site ownership unverified for this directory.</p>'
        }
        foreach ($scopeNote in $directory.SiteScopeNotes) { Add-IisHtml "<p>$(Encode-IisHtml $scopeNote)</p>" }
        foreach ($source in $directory.Sources) {
            foreach ($line in (Format-IisSourceObservation $source)) { Add-IisHtml "<p>$(Encode-IisHtml $line)</p>" }
        }
        if (-not $directory.Sources.Count -and $directory.Caveats.Count) { Add-IisHtml "<p>$(Encode-IisHtml $directory.Caveats[0])</p>" }
        Add-IisHtml '</article>'
    }
    Add-IisHtml '<p class="minor">A site label identifies the current configuration for that directory. Restored or nested files can come from elsewhere. HTTPERR and Windows events are host-level sources. Historical application identity, authentication decisions and client reachability require separate evidence.</p>'
    $zeroFindings = @($fileFindings | Where-Object { $_.Count -eq 0 })
    if ($zeroFindings.Count) {
        Add-IisHtml '<details class="entry"><summary>Rules with no matches or no eligible records</summary><ul class="zero-rules">'
        foreach ($finding in $zeroFindings) {
            $advisory = Get-IisHtmlAdvisoryLink $finding.CVE
            $status = Get-IisHtmlBadge $finding.Status $coverageLabels
            Add-IisHtml "<li class=`"zero-rule`"><div class=`"entry-top`"><p><strong>$(Encode-IisHtml $finding.Rule)</strong> &middot; $advisory</p>$status</div>"
            Add-IisHtml "<p><strong>$(Encode-IisHtml $finding.Result)</strong></p>"
            Add-IisHtml "<p>$(Encode-IisHtml $finding.EligibleRecords) eligible records &middot; $(Encode-IisHtml $finding.IneligibleRecords) ineligible records</p>"
            foreach ($field in $finding.MissingFields) { Add-IisHtml "<p class=`"minor`">Missing or unusable: <code>$(Encode-IisHtml $field.Field)</code> ($(Encode-IisHtml $field.Records))</p>" }
            if ($finding.ContextOnly -and $finding.Status -eq 'Partial') { Add-IisHtml "<p>$(Encode-IisHtml $finding.CoverageExplanation)</p>" }
            Add-IisHtml '</li>'
        }
        Add-IisHtml '</ul></details>'
    }

    Add-IisHtml @"
    </div>
  </section>
  <section class="panel" id="coverage">
    <h2>Log coverage</h2>
    <p class="intro">Coverage describes the retained records and fields that the collector could inspect during the UTC window.</p>
    <div class="stack">
      <h3>IIS and HTTPERR files</h3>
      <p class="minor">$filesRead unique files read. $fileSummary</p>
"@
    foreach ($directory in $fileCoverage) {
        $status = Get-IisHtmlBadge $directory.Status $coverageLabels
        Add-IisHtml "<article class=`"entry`"><div class=`"entry-top`"><h3><code>$(Encode-IisHtml $directory.Path)</code></h3>$status</div>"
        Add-IisHtml "<p class=`"counts`">$(Encode-IisHtml $directory.FilesFound) files found &middot; $(Encode-IisHtml $directory.FilesRead) read &middot; $(Encode-IisHtml $directory.FilesFailed) failed &middot; $(Encode-IisHtml $directory.UnsupportedFiles) unsupported &middot; $(Encode-IisHtml $directory.DuplicateFiles) duplicate</p>"
        Add-IisHtml "<p class=`"counts`">$(Encode-IisHtml $directory.RecordsInWindow) in-window records &middot; $(Encode-IisHtml $directory.MatchingRecords) matching</p>"
        if ($directory.FirstRecordUtc) {
            Add-IisHtml "<p class=`"minor`">First and last observed in-window records (UTC): $(Encode-IisHtml $directory.FirstRecordUtc) to $(Encode-IisHtml $directory.LastRecordUtc).</p>"
        }
        if ($directory.Caveats.Count) {
            Add-IisHtml '<ul class="minor">'
            foreach ($note in $directory.Caveats) { Add-IisHtml "<li>$(Encode-IisHtml $note)</li>" }
            Add-IisHtml '</ul>'
        }
        Add-IisHtml '</article>'
    }
    if ($Report.FileLogs.Caveats.Count) {
        Add-IisHtml '<ul class="minor">'
        foreach ($note in $Report.FileLogs.Caveats) { Add-IisHtml "<li>$(Encode-IisHtml $note)</li>" }
        Add-IisHtml '</ul>'
    }

    Add-IisHtml "<h3>Windows event channels</h3><p class=`"minor`">$eventSummary</p>"
    foreach ($channel in $eventCoverage) {
        $status = Get-IisHtmlBadge $channel.Status $coverageLabels
        $oldest = if ($channel.OldestRetainedUtc) { Encode-IisHtml $channel.OldestRetainedUtc } else { 'Unavailable' }
        Add-IisHtml "<article class=`"entry`"><div class=`"entry-top`"><h3>$(Encode-IisHtml $channel.Channel)</h3>$status</div>"
        Add-IisHtml "<p class=`"counts`">Event ID $(Encode-IisHtml ($channel.EventId -join ', ')) &middot; $(Encode-IisHtml $channel.Reviewed) reviewed &middot; $(Encode-IisHtml $channel.MissingFields) missing fields &middot; $(Encode-IisHtml $channel.MatchingEvents) matching</p>"
        if ($channel.PSObject.Properties['EventCounts'] -and $channel.EventCounts) { Add-IisHtml "<p>Provider: $(Encode-IisHtml $channel.Provider)</p>" }
        Add-IisHtml "<p class=`"minor`">Oldest retained UTC <time>$oldest</time></p>"
        if ($channel.Notes) { Add-IisHtml "<p class=`"minor`">$(Encode-IisHtml $channel.Notes)</p>" }
        Add-IisHtml '</article>'
    }

    Add-IisHtml @'
    </div>
  </section>
  <section class="panel" id="actions">
    <h2>Actions</h2>
    <ol>
'@
    foreach ($action in $Report.Actions) { Add-IisHtml "<li>$(Encode-IisHtml $action)</li>" }
    Add-IisHtml @'
    </ol>
    <p><a href="https://www.cert.europa.eu/publications/security-advisories/2026-024">CERT-EU hunting and recovery guidance</a> &middot; <a href="https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/">Microsoft ASP.NET machine-key rotation guidance</a></p>
  </section>
  <section class="panel" id="host">
    <h2>Host context</h2>
'@
    foreach ($line in (Format-IisRestartDetails $Report.Restart)) {
        Add-IisHtml "<p class=`"minor`">$(Encode-IisHtml $line)</p>"
    }
    Add-IisHtml @'
    <div class="pair">
      <div>
        <h3>Services and driver</h3>
        <dl class="data-list">
'@
    foreach ($service in $Report.Services) {
        Add-IisHtml "<dt>$(Encode-IisHtml $service.Service)</dt><dd>$(Encode-IisHtml $service.State)</dd>"
    }
    Add-IisHtml @'
        </dl>
      </div>
      <div>
        <h3>ASP.NET hosting features</h3>
        <dl class="data-list">
'@
    foreach ($feature in $Report.IisFrameworkHosting) {
        Add-IisHtml "<dt>$(Encode-IisHtml $feature.OptionalFeature)</dt><dd>$(Encode-IisHtml $feature.State)</dd>"
    }
    Add-IisHtml @'
        </dl>
      </div>
    </div>
    <div class="pair">
'@
    foreach ($selection in @(
        @{ Heading = 'Discovered log paths'; Paths = $Report.DiscoveredLogPaths }
        @{ Heading = 'Selected log paths'; Paths = $Report.SelectedLogPaths }
    )) {
        Add-IisHtml "<div><h3>$(Encode-IisHtml $selection.Heading)</h3>"
        if ($selection.Paths.Count) {
            Add-IisHtml '<ul>'
            foreach ($path in $selection.Paths) { Add-IisHtml "<li><code>$(Encode-IisHtml $path)</code></li>" }
            Add-IisHtml '</ul>'
        } else {
            Add-IisHtml '<p class="minor">None.</p>'
        }
        Add-IisHtml '</div>'
    }
    Add-IisHtml '</div>'
    if ($Report.DiscoveryNotes.Count) {
        Add-IisHtml '<ul class="minor">'
        foreach ($note in $Report.DiscoveryNotes) { Add-IisHtml "<li>$(Encode-IisHtml $note)</li>" }
        Add-IisHtml '</ul>'
    }
    Add-IisHtml @'
  </section>
</main>
</body>
</html>
'@
    $html.ToString()
}
#endregion

#region Local report output
function Get-IisReportPath {
    param([string]$Directory, [string]$FileName, [string]$Extension)

    $provider = $null
    $drive = $null
    $candidate = [IO.Path]::Combine($Directory, $FileName)
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($candidate, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem' -or [IO.Path]::GetExtension($resolved) -ne $Extension) {
        throw "Choose a file-system path ending in $Extension for the report."
    }
    return $resolved
}

function Write-IisReportFiles {
    param($Report, [switch]$Overwrite)

    $outputs = [ordered]@{}
    $outputs[$Report.ReportFiles.Html] = ConvertTo-IisAssessmentHtml -Report $Report
    if ($Report.ReportFiles.Json) {
        $outputs[$Report.ReportFiles.Json] = ConvertTo-Json -InputObject $Report -Depth 12
    }
    $encoding = [Text.UTF8Encoding]::new($false)
    $staged = [ordered]@{}
    $published = [Collections.Generic.List[string]]::new()
    try {
        foreach ($target in $outputs.Keys) {
            if ([IO.File]::Exists($target) -and -not $Overwrite) {
                throw "Report already exists at $target. Choose another filename or use -OverwriteReports."
            }
            $parentDir = [IO.Path]::GetDirectoryName($target)
            $null = [IO.Directory]::CreateDirectory($parentDir)
            $temp = [IO.Path]::Combine($parentDir, ('.iis-report-' + [guid]::NewGuid().ToString('N') + '.tmp'))
            $staged[$target] = $temp
            [IO.File]::WriteAllText($temp, $outputs[$target], $encoding)
        }
        foreach ($target in $staged.Keys) {
            if ($Overwrite -and [IO.File]::Exists($target)) {
                [IO.File]::Replace($staged[$target], $target, [Management.Automation.Language.NullString]::Value)
            } else {
                [IO.File]::Move($staged[$target], $target)
            }
            $published.Add($target)
        }
    } catch {
        if ($published.Count) { Write-Warning ('Reports already saved: ' + ($published -join ', ')) }
        throw
    } finally {
        foreach ($temp in $staged.Values) {
            if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
        }
    }
}
#endregion

function Format-IisConsoleSummary {
    param([Parameter(Mandatory)]$Report)

    $counts = $Report.TriageCounts
    $privilege = if ($Report.Elevated) { 'elevated' } else { 'limited privileges' }
    ''
    "IIScream assessment | $($Report.Computer) | $privilege"
    $startLabel = if ($Report.WindowMode -eq 'AllRetained') { 'earliest available' } else { $Report.StartUtc }
    "  Log window (UTC)  $startLabel to $($Report.EndUtc) (end exclusive)"
    '  Services          ' + (($Report.Services | ForEach-Object { "$($_.Service) $($_.State)" }) -join ', ')
    foreach ($line in (Format-IisRestartDetails $Report.Restart)) { "  $line" }

    ''
    'Current patch status'
    foreach ($patch in $Report.Patches) {
        $packages = if ($patch.KB) { " | $($patch.KB)" } else { '' }
        "  $($patch.Component) | $($patch.CVE) | $($patch.Status)$packages"
        if ($patch.Action) { "    $($patch.Action)" }
    }

    ''
    'IIS and HTTPERR file logs'
    $directories = $Report.FileLogs.Coverage
    if ($directories.Count -eq 0) {
        '  Skipped. No file-log directories were selected.'
    } else {
        $records = [long](($directories | Measure-Object -Property RecordsInWindow -Sum).Sum)
        "  Selected directories: $($directories.Count) | Files read: $($counts.FilesRead) | Records in window: $records"
        "  Direct matching records: $($counts.MatchingFileRecords) | Files with matches: $($counts.FilesWithFindings)"
        foreach ($directory in $directories) {
            "  $($directory.Path) | $(Format-IisDirectoryStatus $directory.Status) | Files read: $($directory.FilesRead) | Records in window: $($directory.RecordsInWindow) | Matches: $($directory.MatchingRecords)"
            if ($directory.SiteContext) { '    ' + (Format-IisSiteContext $directory.SiteContext) }
            foreach ($scopeNote in $directory.SiteScopeNotes) { "    $scopeNote" }
            foreach ($source in $directory.Sources) {
                foreach ($line in (Format-IisSourceObservation $source)) { "    $line" }
            }
            if ($directory.Caveats.Count) { "    $($directory.Caveats[0])" }
        }
        foreach ($finding in $Report.FileLogs.Findings) {
            "  $($finding.Rule) | $($finding.Result) | $($finding.Status): $($finding.EligibleRecords) eligible, $($finding.IneligibleRecords) ineligible"
            if ($finding.Count -gt 0) {
                "    $($finding.Description)"
                foreach ($item in $finding.Examples | Select-Object -First 1) {
                    "    $($item.TimestampUtc) | $($item.File) line $($item.Line) | $($item.Observed)"
                }
            }
            if ($finding.MissingFields.Count) {
                $missing = @($finding.MissingFields | ForEach-Object { "$($_.Field) ($($_.Records))" })
                "    First missing or unusable field: $($missing -join ', ')"
            }
            if ($finding.ContextOnly -and $finding.Status -eq 'Partial') { "    $($finding.CoverageExplanation)" }
        }
        if (@($directories | Where-Object RecordsWithoutProtocol -gt 0).Count) {
            '  Some records lack the HTTP version needed to confirm protocol-specific leads.'
        }
    }

    ''
    'Windows event logs'
    $channels = $Report.EventLogs.Coverage
    $reviewed = [long](($channels | Measure-Object -Property Reviewed -Sum).Sum)
    if ($Report.Services | Where-Object { $_.Service -eq 'adfssrv' -and $_.State -eq 'Unknown' }) {
        '  AD FS service detection was inconclusive. Federation logs were skipped.'
    }
    $channelCount = @($channels | Select-Object -ExpandProperty Channel -Unique).Count
    "  Channels checked: $channelCount | Candidate events reviewed: $reviewed | Matching events: $($counts.MatchingEvents) | Channels with matches: $($counts.EventChannelsWithFindings)"
    foreach ($channel in $channels) {
        $displayChannel = $channel.Channel
        if ($channel.PSObject.Properties['EventCounts'] -and $channel.EventCounts) { $displayChannel += " / $($channel.Provider)" }
        "  $displayChannel (ID $($channel.EventId -join ', ')) | $($channel.Status) | Reviewed: $($channel.Reviewed) | Matches: $($channel.MatchingEvents)"
        if ($channel.PSObject.Properties['EventCounts'] -and $channel.EventCounts -and $channel.Reviewed) { '    ' + (Format-IisAdfsEventCounts $channel) }
        if ($channel.Notes) { "    $($channel.Notes)" }
    }
    foreach ($finding in ($Report.EventLogs.Findings | Sort-Object PriorityReview, Count -Descending)) {
        $priority = if ($finding.PSObject.Properties['PriorityReview'] -and $finding.PriorityReview) { 'Priority review | ' }
        "  ${priority}$($finding.Source) | $($finding.Signal) | Events: $($finding.Count)"
        foreach ($item in $finding.RecordEvidence) {
            "    $($item.TimestampUtc) | event $($item.EventId) | record $($item.RecordId) | $($item.Observed)"
        }
    }
    ''
    if ($counts.MatchingFileRecords -or $counts.MatchingEvents) {
        'Investigate the matches using the timestamps and record locators in the report.'
    } else {
        'Zero matches reflect the available telemetry. Review coverage gaps before drawing conclusions about compromise.'
    }
}

#region Assessment entry point
if ($env:OS -ne 'Windows_NT') { throw 'This assessment requires Windows.' }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'Open native 64-bit PowerShell to read the servicing and IIS registry views, then rerun.'
}
function Read-IisLogSelection {
    param([string[]]$Proposed)

    while ($true) {
        $reply = Read-Host 'Press Enter to accept, type E to replace the list, or S to skip file logs'
        if ($null -eq $reply) { throw 'Input unavailable. Use -NonInteractive to accept the proposed directories.' }
        switch ($reply.Trim().ToUpperInvariant()) {
            '' { return $Proposed }
            'S' { return }
            'E' {
                $selected = [System.Collections.Generic.List[string]]::new()
                do {
                    $path = Read-Host 'Enter one literal log directory (blank finishes the list)'
                    if ($null -eq $path) { throw 'Input unavailable while editing the directory list.' }
                    $path = $path.Trim().Trim('"')
                    if ($path) { $selected.Add($path) }
                } while ($path)
                if ($selected.Count) { return $selected.ToArray() }
                Write-Information -InformationAction Continue 'No replacement directories entered. The original list is still proposed.'
            }
        }
    }
}

if ($CheckRestart) {
    $native = [Microsoft.Win32.RegistryView]::Registry32
    if ([Environment]::Is64BitOperatingSystem) { $native = [Microsoft.Win32.RegistryView]::Registry64 }
    $registry = $null
    try {
        $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $native)
    } catch { Write-Verbose 'The native registry view could not be opened for the restart check.' }
    try { return (Get-IisRestartStatus $registry) }
    finally { if ($null -ne $registry) { $registry.Dispose() } }
}
if (-not $ReportDirectory) { $ReportDirectory = Join-Path $PSScriptRoot 'Reports' }
$endUtc = $EndTime.UtcDateTime
$hasStart = $PSBoundParameters.ContainsKey('StartTime')
if (($hasStart -and $AllRetained) -or (($hasStart -or $AllRetained) -and $PSBoundParameters.ContainsKey('Days'))) {
    throw 'Choose one of -StartTime, -Days or -AllRetained.'
}
if ($AllRetained) {
    $windowMode = 'AllRetained'
    $startUtc = [datetime]::SpecifyKind([datetime]::MinValue, [DateTimeKind]::Utc)
} elseif ($hasStart) {
    $windowMode = 'FromStart'
    $startUtc = $StartTime.UtcDateTime
    if ($startUtc -ge $endUtc) { throw 'StartTime must precede EndTime.' }
} else {
    $windowMode = 'Days'
    $startUtc = $endUtc.AddDays(-$Days)
}
$discoveryNotes = @()
$siteLogConfiguration = @()
$detected = @(Get-IisLogLocation -SiteLogConfiguration ([ref]$siteLogConfiguration) -WarningVariable +discoveryNotes)
$proposed = $detected
if ($LogPath.Count) { $proposed = $LogPath }
if (-not $NonInteractive) {
    Write-Information -InformationAction Continue 'Autodetected or fallback IIS / HTTPERR log directories'
    foreach ($path in $detected) { Write-Information -InformationAction Continue "  $path" }
    if (-not $detected.Count) { Write-Information -InformationAction Continue '  No directories discovered.' }
    if ($LogPath.Count) {
        Write-Information -InformationAction Continue 'Your supplied directories are proposed for this scan'
        foreach ($path in $proposed) { Write-Information -InformationAction Continue "  $path" }
    }
    $proposed = @(Read-IisLogSelection $proposed)
}

$reportStem = 'IIS-{0}-{1}-{2}' -f $env:COMPUTERNAME, [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ'), [guid]::NewGuid().ToString('N').Substring(0,8)
if (-not $HtmlPath) { $HtmlPath = "$reportStem.html" }
$destinations = [pscustomobject]@{
    Html = Get-IisReportPath $ReportDirectory $HtmlPath '.html'
    Json = $null
}
if ($Json -or $JsonPath) {
    if (-not $JsonPath) { $JsonPath = "$reportStem.json" }
    $destinations.Json = Get-IisReportPath $ReportDirectory $JsonPath '.json'
}
foreach ($destination in $destinations.Html,$destinations.Json) {
    if ($destination -and -not $OverwriteReports -and [IO.File]::Exists($destination)) {
        throw "Report already exists at $destination. Choose another filename or use -OverwriteReports."
    }
}

if (-not $PassThru) {
    Write-Information -InformationAction Continue "Checking patch levels and Windows events. File-log directories selected: $($proposed.Count)."
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} finally { $identity.Dispose() }
if (-not $elevated) { Write-Warning 'Limited privileges. Some inventory or logs may be unreadable. Run elevated for fuller coverage.' }
$surfaces = foreach ($serviceName in 'W3SVC','WAS','HTTP','adfssrv') {
    try {
        if ($serviceName -eq 'HTTP') {
            $driver = Get-CimInstance Win32_SystemDriver -Filter "Name='HTTP'" -ErrorAction Stop
            $state = if ($driver) { $driver.State } else { 'Not registered' }
        } else {
            $service = Get-Service -Name $serviceName -ErrorAction Stop
            $state = [string]$service.Status
        }
    } catch {
        $state = if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') { 'Not registered' } else { 'Unknown' }
    }
    [pscustomobject]@{ Service = $serviceName; State = $state }
}
$featureNames = 'IIS-ASPNET', 'IIS-ASPNET45'
$featureState = @{}
try {
    $iisFeatures = Get-CimInstance Win32_OptionalFeature -Filter "Name='IIS-ASPNET' OR Name='IIS-ASPNET45'" -ErrorAction Stop
    foreach ($feature in $iisFeatures) {
        $featureState[$feature.Name] = switch ($feature.InstallState) {
            1 { 'Enabled' }; 2 { 'Disabled' }; 3 { 'Absent' }; default { 'Unknown' }
        }
    }
} catch { foreach ($name in $featureNames) { $featureState[$name] = 'Unknown' } }
$frameworkHosting = foreach ($name in $featureNames) {
    $state = if ($featureState.ContainsKey($name)) { $featureState[$name] } else { 'Not listed by provider' }
    [pscustomobject]@{ OptionalFeature = $name; State = $state }
}

$inventory = $null
try {
    $inventory = Get-IisPatchInventory
    $patches = @(Get-IisPatchAssessment -Inventory $inventory -ErrorAction Stop)
    if (-not $patches.Count) { throw 'Empty patch assessment.' }
} catch {
    $failure = $_.Exception.GetType().Name
    $failureDetails = @{
        Status = 'Unknown'; KB = @(); Evidence = "Servicing inventory or catalog unavailable ($failure)."
        Action = 'Verify the integrity of this script, rerun elevated and check the Microsoft advisory for this host.'
    }
    $patches = @(
        New-IisPatchResult -CVE 'CVE-2026-145705' -Component 'HTTP.sys' @failureDetails
        New-IisPatchResult -CVE 'CVE-2026-105519' -Component 'IIS' @failureDetails
        New-IisPatchResult -CVE 'CVE-2026-142748' -Component '.NET Framework 3.5 (ASP.NET)' @failureDetails
        New-IisPatchResult -CVE 'CVE-2026-142748' -Component '.NET Framework 4.x (ASP.NET)' @failureDetails
    )
}
if ($proposed.Count) {
    $files = Get-IisLogAssessment -LogPath $proposed -StartUtc $startUtc -EndUtc $endUtc -SiteLogConfiguration $siteLogConfiguration
} else {
    $files = [pscustomobject]@{ Coverage = @(); Findings = @(); Caveats = @('File logs skipped. No directories selected.') }
}
$adfsService = $surfaces | Where-Object Service -eq 'adfssrv'
$includeAdfs = $adfsService.State -notin 'Not registered','Unknown',''
$events = Get-IisEventAssessment -StartUtc $startUtc -EndUtc $endUtc -AllRetained:$AllRetained -IncludeAdfs:$includeAdfs
Add-IisNearbyEventEvidence $files.Findings $events.Findings
$counts = [ordered]@{
    FilesRead = [long]0; FilesWithFindings = [long]0; MatchingFileRecords = [long]0
    EventChannelsWithFindings = 0; MatchingEvents = [long]0
}
foreach ($directory in $files.Coverage) {
    $counts.FilesRead += [long]$directory.FilesRead
    $counts.FilesWithFindings += [long]$directory.FilesWithFindings
    $counts.MatchingFileRecords += [long]$directory.MatchingRecords
}
foreach ($channel in $events.Coverage) {
    $counts.MatchingEvents += $channel.MatchingEvents
}
$counts.EventChannelsWithFindings = @($events.Coverage | Where-Object MatchingEvents -gt 0 | Select-Object -ExpandProperty Channel -Unique).Count
$actions = @(
    'Use the KB and action listed for each component. Prioritize externally reachable services and complete required restarts.'
    'Review IIS bindings, ASP.NET Framework use and protected applications to establish exposure. Other HTTP.sys services may be exposed even when IIS is absent.'
    'For suspicious evidence, preserve original logs, correlate timestamps with EDR, WAF and application telemetry, and involve incident response. Investigate unexpected IIS worker processes and recently changed application files.'
    'For applications exposed to untrusted networks before patching, review retained history from before disclosure through recovery. Use -StartTime for a fixed start or -AllRetained for earlier available evidence. Consult proxy, WAF and EDR archives for any gaps.'
    'For servers reachable from untrusted networks before patching, CERT-EU recommends compromise checks and post-patch rotation even with zero hunting matches. Scope all sites and pools on those hosts, including shared ASP.NET machine keys and secrets in web.config or readable by a pool. Include servers of uncertain prior reachability until verified. If compromise is suspected, preserve evidence, contain the host and establish a trusted environment before deploying replacement secrets.'
    'Coordinate rotation with the application owner. Where a farm shares explicit machine keys, deploy a fresh validation and decryption key pair consistently across that application. Plan for reauthentication and recovery of data protected by the old keys. Rotate exposed credentials at their issuer, revoke old credentials and verify cross-node requests.'
    'Counts describe observations in the available records. A request match may be a scan. Patching today and zero matches cannot establish that the host was never compromised.'
)
$report = [pscustomobject][ordered]@{
    Computer = $env:COMPUTERNAME; Elevated = $elevated; ReportFiles = $destinations
    Restart = $inventory.Restart
    WindowMode = $windowMode; StartUtc = if ($AllRetained) { $null } else { $startUtc.ToString('o') }; EndUtc = $endUtc.ToString('o')
    Services = @($surfaces); IisFrameworkHosting = @($frameworkHosting); Patches = $patches
    DiscoveredLogPaths = $detected; SelectedLogPaths = @($proposed)
    DiscoveryNotes = @($discoveryNotes | ForEach-Object { [string]$_ })
    TriageCounts = [pscustomobject]$counts; FileLogs = $files; EventLogs = $events; Actions = $actions
}
Write-IisReportFiles -Report $report -Overwrite:$OverwriteReports
if ($PassThru) { return $report }
Format-IisConsoleSummary $report | ForEach-Object { Write-Information -InformationAction Continue $_ }
Write-Information -InformationAction Continue "HTML report saved to $($destinations.Html)"
if ($destinations.Json) { Write-Information -InformationAction Continue "JSON report saved to $($destinations.Json)" }
#endregion

<#
MIT License

Copyright (c) 2026 shaarkys

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
#>
