# Action: Download and install a specific approved official Windows Update driver by UpdateID
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern("^[0-9a-fA-F\-]{8,64}$")]
    [string]$UpdateId
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $searchResult = $searcher.Search("IsInstalled=0 and Type='Driver'")

    $target = $null
    foreach ($u in $searchResult.Updates) {
        if ([string]$u.Identity.UpdateID -eq $UpdateId) {
            $target = $u
            break
        }
    }
    if (-not $target) {
        throw "Windows Update driver '$UpdateId' is no longer pending or could not be found."
    }

    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    $coll.Add($target) | Out-Null

    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $coll
    $dlResult = $downloader.Download()
    if ($dlResult.ResultCode -ne 2) {
        throw "Driver download did not succeed (ResultCode=$($dlResult.ResultCode))."
    }

    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $coll
    $instResult = $installer.Install()
    $ok = ($instResult.ResultCode -eq 2)
    $rebootNote = if ($instResult.RebootRequired) { " A reboot is required to complete installation." } else { "" }

    [ordered]@{
        ok       = $ok
        message  = "Installed Windows Update driver '$($target.Title)' (ResultCode=$($instResult.ResultCode)).$rebootNote"
        rollback = "# To roll back a driver, open Device Manager -> Device Properties -> Driver -> Roll Back Driver, or restore from the session driver_backup folder via pnputil."
    } | ConvertTo-Json -Depth 3
} catch {
    [ordered]@{
        ok       = $false
        message  = "Driver update failed for '$UpdateId': $($_.Exception.Message)"
        rollback = ""
    } | ConvertTo-Json -Depth 3
}
