# Action: Cleanly uninstall or upgrade an approved Appx or Winget application
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("uninstall", "upgrade")]
    [string]$Operation,

    [Parameter(Mandatory = $true)]
    [ValidateSet("Appx", "Winget")]
    [string]$Source,

    [Parameter(Mandatory = $true)]
    [string]$Identifier
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

try {
    if ($Operation -eq "uninstall" -and $Source -eq "Appx") {
        Remove-AppxPackage -Package $Identifier -ErrorAction Stop
        [ordered]@{
            ok       = $true
            message  = "Uninstalled Microsoft Store package '$Identifier'."
            rollback = "# Reinstall anytime from the Microsoft Store if needed."
        } | ConvertTo-Json -Depth 3
    } elseif ($Operation -eq "uninstall" -and $Source -eq "Winget") {
        $out = & winget uninstall --id $Identifier --exact --silent --accept-source-agreements 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0) {
            [ordered]@{
                ok       = $true
                message  = "Uninstalled '$Identifier' via winget."
                rollback = "winget install --id '$Identifier' --exact"
            } | ConvertTo-Json -Depth 3
        } else {
            throw "winget uninstall failed (exit $LASTEXITCODE): $out"
        }
    } elseif ($Operation -eq "upgrade" -and $Source -eq "Winget") {
        $out = & winget upgrade --id $Identifier --exact --silent --accept-package-agreements --accept-source-agreements 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0) {
            [ordered]@{
                ok       = $true
                message  = "Upgraded '$Identifier' via winget."
                rollback = "# App upgraded via official winget package repository."
            } | ConvertTo-Json -Depth 3
        } else {
            throw "winget upgrade failed (exit $LASTEXITCODE): $out"
        }
    } else {
        throw "Unsupported combination: Operation=$Operation Source=$Source"
    }
} catch {
    [ordered]@{
        ok       = $false
        message  = "App action ($Operation / $Source / $Identifier) failed: $($_.Exception.Message)"
        rollback = ""
    } | ConvertTo-Json -Depth 3
}
