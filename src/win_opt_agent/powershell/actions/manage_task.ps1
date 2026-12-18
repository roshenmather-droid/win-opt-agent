# Action: Disable an approved third-party Scheduled Task (blocks core \Microsoft\Windows\ tasks)
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TaskName,

    [Parameter(Mandatory = $true)]
    [string]$TaskPath
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

if ($TaskPath.ToLower().StartsWith("\microsoft\windows\")) {
    [ordered]@{
        ok       = $false
        message  = "Blocked: Core Windows scheduled tasks cannot be disabled."
        rollback = ""
    } | ConvertTo-Json -Depth 3
    exit 1
}

try {
    Disable-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop | Out-Null
    $eName = $TaskName.Replace("'", "''")
    $ePath = $TaskPath.Replace("'", "''")
    $rollbackCmd = "Enable-ScheduledTask -TaskName '$eName' -TaskPath '$ePath'"
    [ordered]@{
        ok       = $true
        message  = "Disabled scheduled task '$TaskPath$TaskName'."
        rollback = $rollbackCmd
    } | ConvertTo-Json -Depth 3
} catch {
    [ordered]@{
        ok       = $false
        message  = "Failed to disable scheduled task '$TaskName': $($_.Exception.Message)"
        rollback = ""
    } | ConvertTo-Json -Depth 3
}
