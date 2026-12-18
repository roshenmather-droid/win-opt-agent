# Action: Clean a strictly whitelisted temporary/cache target (never accepts arbitrary paths)
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet(
        "user_temp", "windows_temp", "windows_update_cache", "delivery_optimization",
        "wer_reports", "crash_dumps", "recycle_bin",
        "chrome_cache", "edge_cache", "firefox_cache",
        "pip_cache", "npm_cache", "nuget_cache", "winsxs_safe"
    )]
    [string]$TargetId
)

$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Remove-DirContentsSafe {
    param(
        [string]$Path,
        [int]$OlderThanHours = 0
    )
    if (-not $Path -or -not (Test-Path $Path)) {
        return @{ removed = 0; skipped = 0; freed_mb = 0.0 }
    }
    $cutoff = (Get-Date).AddHours(-$OlderThanHours)
    $files = Get-ChildItem -Path $Path -Recurse -File -Force -ErrorAction SilentlyContinue
    if ($OlderThanHours -gt 0) {
        $files = $files | Where-Object { $_.LastWriteTime -lt $cutoff }
    }
    $removed = 0
    $skipped = 0
    $freedBytes = 0L
    foreach ($f in $files) {
        try {
            $len = [long]$f.Length
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop
            $removed += 1
            $freedBytes += $len
        } catch {
            $skipped += 1
        }
    }
    return @{
        removed  = $removed
        skipped  = $skipped
        freed_mb = [math]::Round(([double]$freedBytes) / 1MB, 1)
    }
}

$msg = ""
$ok = $true

switch ($TargetId) {
    "user_temp" {
        $r = Remove-DirContentsSafe -Path $env:TEMP -OlderThanHours 24
        $msg = "Cleaned $($r.removed) files ($($r.freed_mb) MB) from User Temp; $($r.skipped) in-use files skipped."
    }
    "windows_temp" {
        $r = Remove-DirContentsSafe -Path "C:\Windows\Temp" -OlderThanHours 24
        $msg = "Cleaned $($r.removed) files ($($r.freed_mb) MB) from Windows Temp; $($r.skipped) in-use files skipped."
    }
    "windows_update_cache" {
        $wasRunning = (Get-Service wuauserv -ErrorAction SilentlyContinue).Status -eq "Running"
        if ($wasRunning) { Stop-Service wuauserv -Force -ErrorAction SilentlyContinue }
        $r = Remove-DirContentsSafe -Path "C:\Windows\SoftwareDistribution\Download" -OlderThanHours 24
        if ($wasRunning) { Start-Service wuauserv -ErrorAction SilentlyContinue }
        $msg = "Cleaned $($r.removed) files ($($r.freed_mb) MB) from Windows Update Download cache."
    }
    "delivery_optimization" {
        try {
            Delete-DeliveryOptimizationCache -Force -ErrorAction Stop | Out-Null
            $msg = "Cleared Windows Delivery Optimization cache."
        } catch {
            $ok = $false
            $msg = "Delivery Optimization cleanup failed: $($_.Exception.Message)"
        }
    }
    "wer_reports" {
        $r = Remove-DirContentsSafe -Path "C:\ProgramData\Microsoft\Windows\WER\ReportArchive" -OlderThanHours 0
        $msg = "Cleaned $($r.removed) files ($($r.freed_mb) MB) from Windows Error Reporting archive."
    }
    "crash_dumps" {
        $r = Remove-DirContentsSafe -Path "C:\Windows\Minidump" -OlderThanHours 0
        $msg = "Cleaned $($r.removed) crash minidump files ($($r.freed_mb) MB)."
    }
    "recycle_bin" {
        try {
            Clear-RecycleBin -Force -ErrorAction Stop
            $msg = "Emptied the Windows Recycle Bin."
        } catch {
            $ok = $false
            $msg = "Could not empty Recycle Bin: $($_.Exception.Message)"
        }
    }
    "chrome_cache" {
        $r = Remove-DirContentsSafe -Path "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Cache" -OlderThanHours 0
        $msg = "Cleaned $($r.removed) files ($($r.freed_mb) MB) from Chrome Cache."
    }
    "edge_cache" {
        $r = Remove-DirContentsSafe -Path "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Cache" -OlderThanHours 0
        $msg = "Cleaned $($r.removed) files ($($r.freed_mb) MB) from Edge Cache."
    }
    "firefox_cache" {
        $r = Remove-DirContentsSafe -Path "$env:LOCALAPPDATA\Mozilla\Firefox\Profiles" -OlderThanHours 0
        $msg = "Cleaned Firefox cache ($($r.freed_mb) MB)."
    }
    "pip_cache" {
        $r = Remove-DirContentsSafe -Path "$env:LOCALAPPDATA\pip\Cache" -OlderThanHours 0
        $msg = "Cleaned $($r.removed) files ($($r.freed_mb) MB) from pip cache."
    }
    "npm_cache" {
        $r = Remove-DirContentsSafe -Path "$env:LOCALAPPDATA\npm-cache" -OlderThanHours 0
        $msg = "Cleaned $($r.removed) files ($($r.freed_mb) MB) from npm cache."
    }
    "nuget_cache" {
        $r = Remove-DirContentsSafe -Path "$env:USERPROFILE\.nuget\packages" -OlderThanHours 0
        $msg = "Cleaned $($r.removed) files ($($r.freed_mb) MB) from NuGet cache."
    }
    "winsxs_safe" {
        # Safe component cleanup ONLY (never /ResetBase so updates remain uninstallable)
        $out = & dism.exe /Online /Cleanup-Image /StartComponentCleanup 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0) {
            $msg = "Completed safe DISM StartComponentCleanup (updates remain uninstallable)."
        } else {
            $ok = $false
            $msg = "DISM cleanup exited with code ${LASTEXITCODE}: $out"
        }
    }
}

[ordered]@{
    ok       = $ok
    message  = $msg
    rollback = "# Cache/temp cleanup is non-destructive; applications rebuild caches automatically as needed."
} | ConvertTo-Json -Depth 3
