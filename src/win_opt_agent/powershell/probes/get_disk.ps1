# Read-only probe: Disk volumes, SMART health, TRIM, reclaimable cache sizes, WinSxS, and large files
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Measure-DirSafe {
    param(
        [string]$Path,
        [int]$OlderThanHours = 0
    )
    if (-not $Path -or -not (Test-Path $Path)) {
        return @{ size_mb = 0.0; file_count = 0 }
    }
    $cutoff = (Get-Date).AddHours(-$OlderThanHours)
    $files = Get-ChildItem -Path $Path -Recurse -File -Force -ErrorAction SilentlyContinue
    if ($OlderThanHours -gt 0) {
        $files = $files | Where-Object { $_.LastWriteTime -lt $cutoff }
    }
    $stats = $files | Measure-Object -Property Length -Sum
    $sumBytes = if ($null -ne $stats.Sum) { [double]$stats.Sum } else { 0.0 }
    $fileCount = if ($null -ne $stats.Count) { [int]$stats.Count } else { 0 }
    return @{
        size_mb    = [math]::Round(($sumBytes / 1MB), 1)
        file_count = $fileCount
    }
}

# Map physical disks for media type & health
$physDisks = @(Get-PhysicalDisk)
$primaryDisk = $physDisks | Select-Object -First 1
$primaryMedia = if ($primaryDisk) {
    if ($primaryDisk.BusType -eq "NVMe") { "NVMe" } else { [string]$primaryDisk.MediaType }
} else { "Unknown" }

$reliability = $null
if ($primaryDisk) {
    try { $reliability = $primaryDisk | Get-StorageReliabilityCounter } catch { }
}

$volumes = @(Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq "Fixed" } | ForEach-Object {
    $sizeGb = [math]::Round(([double]$_.Size) / 1GB, 2)
    $freeGb = [math]::Round(([double]$_.SizeRemaining) / 1GB, 2)
    $freePct = if ($sizeGb -gt 0) { [math]::Round(($freeGb / $sizeGb) * 100, 1) } else { 0.0 }
    [ordered]@{
        drive_letter  = [string]$_.DriveLetter
        label         = [string]$_.FileSystemLabel
        file_system   = [string]$_.FileSystem
        size_gb       = $sizeGb
        free_gb       = $freeGb
        free_percent  = $freePct
        media_type    = $primaryMedia
        health_status = [string]$_.HealthStatus
        wear_percent  = if ($null -ne $reliability -and $null -ne $reliability.Wear) { [int]$reliability.Wear } else { $null }
        temperature_c = if ($null -ne $reliability -and $null -ne $reliability.Temperature) { [int]$reliability.Temperature } else { $null }
    }
})

# TRIM status (0 means TRIM is enabled on NTFS)
$trimEnabled = $null
try {
    $fsutilOut = & fsutil behavior query DisableDeleteNotify 2>&1 | Out-String
    if ($fsutilOut -match "NTFS DisableDeleteNotify\s*=\s*(\d)") {
        $trimEnabled = ($Matches[1] -eq "0")
    } elseif ($fsutilOut -match "DisableDeleteNotify\s*=\s*(\d)") {
        $trimEnabled = ($Matches[1] -eq "0")
    }
} catch { }

# Hibernation file size
$hiberGb = 0.0
$hiberFile = Get-Item -Path "C:\hiberfil.sys" -Force -ErrorAction SilentlyContinue
if ($hiberFile) {
    $hiberGb = [math]::Round(([double]$hiberFile.Length) / 1GB, 2)
}

# Reclaimable buckets (read-only measurements)
$buckets = @()
$targets = @(
    @{ id = "user_temp"; label = "User Temp Files (>24h)"; path = $env:TEMP; hours = 24; admin = $false; desc = "Temporary files created by applications older than 24 hours." },
    @{ id = "windows_temp"; label = "Windows System Temp (>24h)"; path = "C:\Windows\Temp"; hours = 24; admin = $true; desc = "System-wide temporary files older than 24 hours." },
    @{ id = "windows_update_cache"; label = "Windows Update Download Cache"; path = "C:\Windows\SoftwareDistribution\Download"; hours = 24; admin = $true; desc = "Cached installer payloads already downloaded by Windows Update." },
    @{ id = "wer_reports"; label = "Windows Error Reporting Logs"; path = "C:\ProgramData\Microsoft\Windows\WER\ReportArchive"; hours = 0; admin = $true; desc = "Archived application crash diagnostic reports." },
    @{ id = "crash_dumps"; label = "System Crash Dumps"; path = "C:\Windows\Minidump"; hours = 0; admin = $true; desc = "Old kernel BSOD minidump files." },
    @{ id = "chrome_cache"; label = "Google Chrome Cache (Cache Only)"; path = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Cache"; hours = 0; admin = $false; desc = "Temporary web cache only. Never touches bookmarks, cookies, history, or passwords." },
    @{ id = "edge_cache"; label = "Microsoft Edge Cache (Cache Only)"; path = "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Cache"; hours = 0; admin = $false; desc = "Temporary web cache only. Never touches bookmarks, cookies, history, or passwords." },
    @{ id = "pip_cache"; label = "Python pip Cache"; path = "$env:LOCALAPPDATA\pip\Cache"; hours = 0; admin = $false; desc = "Downloaded Python wheel archive cache." },
    @{ id = "npm_cache"; label = "Node.js npm Cache"; path = "$env:LOCALAPPDATA\npm-cache"; hours = 0; admin = $false; desc = "Downloaded npm package cache." },
    @{ id = "nuget_cache"; label = "NuGet Package Cache"; path = "$env:USERPROFILE\.nuget\packages"; hours = 0; admin = $false; desc = "Cached .NET NuGet packages." }
)

foreach ($t in $targets) {
    $m = Measure-DirSafe -Path $t.path -OlderThanHours $t.hours
    $buckets += [ordered]@{
        target_id      = $t.id
        label          = $t.label
        path           = [string]$t.path
        size_mb        = $m.size_mb
        file_count     = $m.file_count
        requires_admin = [bool]$t.admin
        description    = $t.desc
    }
}

# Recycle Bin size via Shell COM
try {
    $shell = New-Object -ComObject Shell.Application
    $rb = $shell.NameSpace(0xA)
    $rbBytes = 0L
    $rbCount = 0
    foreach ($item in $rb.Items()) {
        $rbBytes += [long]$item.Size
        $rbCount += 1
    }
    $buckets += [ordered]@{
        target_id      = "recycle_bin"
        label          = "Recycle Bin"
        path           = "Recycle Bin"
        size_mb        = [math]::Round(([double]$rbBytes) / 1MB, 1)
        file_count     = $rbCount
        requires_admin = $false
        description    = "Deleted files waiting in the Windows Recycle Bin."
    }
} catch { }

# WinSxS Component Store analysis (admin only)
$winsxsMb = $null
$winsxsRec = $false
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    try {
        $dismOut = & dism.exe /Online /Cleanup-Image /AnalyzeComponentStore 2>&1 | Out-String
        if ($dismOut -match "Component Store Cleanup Recommended\s*:\s*Yes") {
            $winsxsRec = $true
        }
        if ($dismOut -match "Reclaimable Packages\s*:\s*(\d+)") {
            # Estimate reclaimable GB if reported
        }
        if ($dismOut -match "Backups and Disabled Features\s*:\s*([\d\.]+)\s*(GB|MB)") {
            $val = [double]$Matches[1]
            $winsxsMb = if ($Matches[2] -eq "GB") { [math]::Round($val * 1024, 1) } else { [math]::Round($val, 1) }
        }
    } catch { }
}

# Top 20 large files (>100 MB) in Downloads (read-only informational)
$largeFiles = @()
$downloadsDir = Join-Path $env:USERPROFILE "Downloads"
if (Test-Path $downloadsDir) {
    $largeFiles = @(Get-ChildItem -Path $downloadsDir -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -ge 100MB } |
        Sort-Object -Property Length -Descending |
        Select-Object -First 20 |
        ForEach-Object {
            [ordered]@{
                path          = $_.FullName
                size_mb       = [math]::Round(([double]$_.Length) / 1MB, 1)
                last_modified = $_.LastWriteTime.ToString("yyyy-MM-dd")
            }
        })
}

$result = [ordered]@{
    volumes                    = $volumes
    trim_enabled               = $trimEnabled
    hiberfil_size_gb           = $hiberGb
    winsxs_reclaimable_mb      = $winsxsMb
    winsxs_cleanup_recommended = $winsxsRec
    reclaimable_buckets        = $buckets
    large_files                = $largeFiles
}

$result | ConvertTo-Json -Depth 6
