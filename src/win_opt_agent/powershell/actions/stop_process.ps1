# Action: Gracefully stop an approved non-protected running process
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ProcessName
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$protected = @("system", "idle", "registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost", "dwm", "explorer", "msmpeng")
$cleanName = $ProcessName -replace "\.exe$", ""
if ($protected -contains $cleanName.ToLower()) {
    [ordered]@{
        ok       = $false
        message  = "Blocked by script safeguard: '$cleanName' is a protected system process."
        rollback = ""
    } | ConvertTo-Json -Depth 3
    exit 1
}

try {
    $procs = @(Get-Process -Name $cleanName -ErrorAction Stop)
    foreach ($p in $procs) {
        if ($p.MainWindowHandle -ne 0) {
            $p.CloseMainWindow() | Out-Null
        }
    }
    Start-Sleep -Seconds 2
    $remaining = @(Get-Process -Name $cleanName -ErrorAction SilentlyContinue)
    if ($remaining.Count -gt 0) {
        $remaining | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    [ordered]@{
        ok       = $true
        message  = "Stopped $($procs.Count) instance(s) of '$cleanName'."
        rollback = "# Relaunch '$cleanName' from the Start Menu whenever needed."
    } | ConvertTo-Json -Depth 3
} catch {
    [ordered]@{
        ok       = $false
        message  = "Could not stop '$cleanName': $($_.Exception.Message)"
        rollback = ""
    } | ConvertTo-Json -Depth 3
}
