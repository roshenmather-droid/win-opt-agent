# Action: Disable an approved Registry Startup entry and emit an exact rollback command
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Name,

    [Parameter(Mandatory = $true)]
    [string]$RegistryPath
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$allowedPaths = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)
if ($allowedPaths -notcontains $RegistryPath) {
    [ordered]@{
        ok       = $false
        message  = "Blocked: '$RegistryPath' is not an allowed Windows Startup Run key."
        rollback = ""
    } | ConvertTo-Json -Depth 3
    exit 1
}

try {
    $currentVal = (Get-ItemProperty -Path $RegistryPath -Name $Name -ErrorAction Stop).$Name
    Remove-ItemProperty -Path $RegistryPath -Name $Name -ErrorAction Stop
    $escapedVal = ([string]$currentVal).Replace("'", "''")
    $escapedName = $Name.Replace("'", "''")
    $rollbackCmd = "Set-ItemProperty -Path '$RegistryPath' -Name '$escapedName' -Value '$escapedVal'"
    [ordered]@{
        ok       = $true
        message  = "Disabled startup entry '$Name' from $RegistryPath."
        rollback = $rollbackCmd
    } | ConvertTo-Json -Depth 3
} catch {
    [ordered]@{
        ok       = $false
        message  = "Failed to disable startup entry '$Name': $($_.Exception.Message)"
        rollback = ""
    } | ConvertTo-Json -Depth 3
}
