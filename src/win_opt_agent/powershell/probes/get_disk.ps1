# Read-only probe: Disk volumes, SMART health, TRIM, hiberfil.sys, Recycle Bin, and WinSxS
# (Directory/cache traversal and large Downloads scanning are handled natively in Python.)
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# Map physical disks for media type & SMART reliability health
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

# Hibernation file size (advisory metric only)
$hiberGb = 0.0
$hiberFile = Get-Item -Path "C:\hiberfil.sys" -Force -ErrorAction SilentlyContinue
if ($hiberFile) {
    $hiberGb = [math]::Round(([double]$hiberFile.Length) / 1GB, 2)
}

# Recycle Bin size via Windows Shell COM
$buckets = @()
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
        if ($dismOut -match "Backups and Disabled Features\s*:\s*([\d\.]+)\s*(GB|MB)") {
            $val = [double]$Matches[1]
            $winsxsMb = if ($Matches[2] -eq "GB") { [math]::Round($val * 1024, 1) } else { [math]::Round($val, 1) }
        }
    } catch { }
}

$result = [ordered]@{
    volumes                    = $volumes
    trim_enabled               = $trimEnabled
    hiberfil_size_gb           = $hiberGb
    winsxs_reclaimable_mb      = $winsxsMb
    winsxs_cleanup_recommended = $winsxsRec
    reclaimable_buckets        = $buckets
    large_files                = @()
}

$result | ConvertTo-Json -Depth 6
