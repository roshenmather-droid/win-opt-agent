# Action: Export Startup Registry Keys, Service States, and (optionally) Third-Party Drivers
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BackupDir,

    [switch]$IncludeDrivers
)

$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null

$startupDir = Join-Path $BackupDir "startup_reg"
New-Item -ItemType Directory -Path $startupDir -Force | Out-Null

& reg.exe export "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" (Join-Path $startupDir "hkcu_run.reg") /y 2>&1 | Out-Null
& reg.exe export "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" (Join-Path $startupDir "hklm_run.reg") /y 2>&1 | Out-Null

$servicesPath = Join-Path $BackupDir "services_backup.json"
Get-CimInstance Win32_Service | Select-Object Name, DisplayName, StartMode, State | ConvertTo-Json -Depth 4 | Set-Content -Path $servicesPath -Encoding UTF8

$driverBackupDir = ""
if ($IncludeDrivers) {
    $driverBackupDir = Join-Path $BackupDir "driver_backup"
    New-Item -ItemType Directory -Path $driverBackupDir -Force | Out-Null
    & pnputil.exe /export-driver * $driverBackupDir 2>&1 | Out-Null
}

[ordered]@{
    ok                   = $true
    startup_backup_path  = $startupDir
    services_backup_path = $servicesPath
    driver_backup_path   = $driverBackupDir
} | ConvertTo-Json -Depth 4
