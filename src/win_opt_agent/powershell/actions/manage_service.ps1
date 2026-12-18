# Action: Switch an approved non-core Windows service from Automatic to Manual (reversible)
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ServiceName
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

try {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
    if (-not $svc) {
        throw "Service '$ServiceName' not found."
    }
    $origMode = if ($svc.StartMode -eq "Auto") { "Automatic" } else { [string]$svc.StartMode }
    Set-Service -Name $ServiceName -StartupType Manual -ErrorAction Stop
    $rollbackCmd = "Set-Service -Name '$ServiceName' -StartupType $origMode"
    [ordered]@{
        ok       = $true
        message  = "Changed service '$ServiceName' startup type from $origMode to Manual."
        rollback = $rollbackCmd
    } | ConvertTo-Json -Depth 3
} catch {
    [ordered]@{
        ok       = $false
        message  = "Failed to update service '$ServiceName': $($_.Exception.Message)"
        rollback = ""
    } | ConvertTo-Json -Depth 3
}
