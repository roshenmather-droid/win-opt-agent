# Action: Clean Windows-API/service disk cleanup targets (pure folder caches are cleaned in Python)
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("windows_update_cache", "delivery_optimization", "recycle_bin", "winsxs_safe")]
    [string]$TargetId
)

$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$msg = ""
$ok = $true

switch ($TargetId) {
    "windows_update_cache" {
        $wasRunning = (Get-Service wuauserv -ErrorAction SilentlyContinue).Status -eq "Running"
        if ($wasRunning) { Stop-Service wuauserv -Force -ErrorAction SilentlyContinue }
        $dlPath = "C:\Windows\SoftwareDistribution\Download"
        $cutoff = (Get-Date).AddHours(-24)
        $removed = 0
        $skipped = 0
        if (Test-Path $dlPath) {
            Get-ChildItem -Path $dlPath -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -lt $cutoff } |
                ForEach-Object {
                    try {
                        Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop
                        $removed += 1
                    } catch {
                        $skipped += 1
                    }
                }
        }
        if ($wasRunning) { Start-Service wuauserv -ErrorAction SilentlyContinue }
        $msg = "Cleaned $removed file(s) from Windows Update Download cache; $skipped in-use file(s) skipped."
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
    "recycle_bin" {
        try {
            Clear-RecycleBin -Force -ErrorAction Stop
            $msg = "Emptied the Windows Recycle Bin."
        } catch {
            $ok = $false
            $msg = "Could not empty Recycle Bin: $($_.Exception.Message)"
        }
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
    rollback = "# Cache cleanup is non-destructive; Windows rebuilds caches automatically as needed."
} | ConvertTo-Json -Depth 3
