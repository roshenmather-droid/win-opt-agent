# Read-only probe: Installed Win32 Apps, Appx Store Packages, and Outdated Winget Apps
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$uninstallRoots = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
)

$seenNames = @{}
$win32Apps = @()
foreach ($root in $uninstallRoots) {
    Get-ItemProperty -Path $root -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and -not $_.SystemComponent } | ForEach-Object {
        $name = ([string]$_.DisplayName).Trim()
        if (-not $seenNames.ContainsKey($name)) {
            $seenNames[$name] = $true
            $sizeMb = if ($_.EstimatedSize) { [math]::Round(([double]$_.EstimatedSize) / 1024, 1) } else { 0.0 }
            $win32Apps += [ordered]@{
                name              = $name
                publisher         = [string]$_.Publisher
                version           = [string]$_.DisplayVersion
                estimated_size_mb = $sizeMb
                install_date      = [string]$_.InstallDate
                source            = "Win32"
                identifier        = [string]$_.PSChildName
                uninstall_string  = [string]$_.UninstallString
            }
        }
    }
}

$appxApps = @(Get-AppxPackage | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable } | ForEach-Object {
    [ordered]@{
        name              = [string]$_.Name
        publisher         = [string]$_.Publisher
        version           = [string]$_.Version
        estimated_size_mb = 0.0
        install_date      = ""
        source            = "Appx"
        identifier        = [string]$_.PackageFullName
        uninstall_string  = ""
    }
})

# Check winget upgrade availability (read-only)
$wingetAvailable = [bool](Get-Command winget -ErrorAction SilentlyContinue)
$outdatedWinget = @()
if ($wingetAvailable) {
    try {
        $raw = & winget upgrade --accept-source-agreements --disable-interactivity 2>$null
        $inTable = $false
        foreach ($line in $raw) {
            if ($line -match "^-{5,}") {
                $inTable = $true
                continue
            }
            if (-not $inTable) { continue }
            if ($line -match "^\d+\s+upgrades?\s+available") { break }
            $trimmed = $line.Trim()
            if (-not $trimmed) { continue }
            # Split by 2+ spaces for winget fixed-width columns: Name, Id, Version, Available, Source
            $cols = $trimmed -split "\s{2,}"
            if ($cols.Length -ge 4 -and $cols[1] -match "\.") {
                $outdatedWinget += [ordered]@{
                    name              = $cols[0].Trim()
                    winget_id         = $cols[1].Trim()
                    installed_version = $cols[2].Trim()
                    available_version = $cols[3].Trim()
                }
            }
        }
    } catch { }
}

$result = [ordered]@{
    win32_apps          = $win32Apps
    appx_packages       = $appxApps
    outdated_winget_apps = $outdatedWinget
    winget_available    = $wingetAvailable
}

$result | ConvertTo-Json -Depth 6
