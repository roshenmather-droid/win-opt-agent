# Action: Optimize a drive volume (TRIM for SSD/NVMe, Defrag for HDD)
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern("^[A-Z]$")]
    [string]$DriveLetter,

    [ValidateSet("ReTrim", "Defrag")]
    [string]$Operation = "ReTrim"
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

try {
    if ($Operation -eq "ReTrim") {
        Optimize-Volume -DriveLetter $DriveLetter -ReTrim -Verbose
        $msg = "Completed SSD TRIM optimization on drive ${DriveLetter}:\."
    } else {
        Optimize-Volume -DriveLetter $DriveLetter -Defrag -Verbose
        $msg = "Completed HDD defragmentation on drive ${DriveLetter}:\."
    }
    [ordered]@{
        ok       = $true
        message  = $msg
        rollback = "# Volume optimization does not alter user files and requires no rollback."
    } | ConvertTo-Json -Depth 3
} catch {
    [ordered]@{
        ok       = $false
        message  = "Optimize-Volume failed on ${DriveLetter}:\: $($_.Exception.Message)"
        rollback = ""
    } | ConvertTo-Json -Depth 3
}
