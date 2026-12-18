# Action: Create a Windows System Restore Point before making system changes
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Description
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

try {
    Enable-ComputerRestore -Drive "C:\" -ErrorAction SilentlyContinue
    Checkpoint-Computer -Description $Description -RestorePointType "MODIFY_SETTINGS"
    [ordered]@{
        ok      = $true
        message = "System Restore Point created: $Description"
    } | ConvertTo-Json -Depth 3
} catch {
    # Note: Windows throttles restore points to 1 per 24 hours by default (FrequencyLimit)
    [ordered]@{
        ok      = $false
        message = "Could not create System Restore Point (may require Admin or 24h cooldown): $($_.Exception.Message)"
    } | ConvertTo-Json -Depth 3
}
