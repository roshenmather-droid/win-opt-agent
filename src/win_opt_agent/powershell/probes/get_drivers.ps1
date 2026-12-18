# Read-only probe: Hardware Vendor, GPU, PnP Signed Drivers, Errored Devices, and Windows Update Driver Check
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { [string]$_.Name } | Where-Object { $_ })

# Errored PnP devices (yellow bang / problem code != 0)
$errored = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 } | ForEach-Object {
    [ordered]@{
        device_name    = if ($_.Name) { [string]$_.Name } else { [string]$_.DeviceID }
        device_class   = [string]$_.PNPClass
        manufacturer   = [string]$_.Manufacturer
        driver_version = ""
        driver_date    = ""
        age_days       = $null
        is_signed      = $true
        problem_code   = [int]$_.ConfigManagerErrorCode
        status         = [string]$_.Status
        inf_name       = ""
    }
})

# Signed PnP drivers — flag key hardware classes older than 730 days (24 months)
$keyClasses = @("Display", "Net", "MEDIA", "SCSIAdapter", "HDC", "USB", "Bluetooth", "System")
$now = Get-Date
$allDrivers = @(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName })
$outdated = @()

foreach ($d in $allDrivers) {
    if ($d.DeviceClass -notin $keyClasses) { continue }
    $ageDays = $null
    $dateStr = ""
    if ($d.DriverDate) {
        try {
            $dt = [datetime]$d.DriverDate
            $dateStr = $dt.ToString("yyyy-MM-dd")
            $ageDays = [int](($now - $dt).TotalDays)
        } catch { }
    }
    if ($null -ne $ageDays -and $ageDays -ge 730 -and $d.Manufacturer -notmatch "Microsoft|Standard|\(Standard") {
        $outdated += [ordered]@{
            device_name    = [string]$d.DeviceName
            device_class   = [string]$d.DeviceClass
            manufacturer   = [string]$d.Manufacturer
            driver_version = [string]$d.DriverVersion
            driver_date    = $dateStr
            age_days       = $ageDays
            is_signed      = [bool]$d.IsSigned
            problem_code   = 0
            status         = "OK"
            inf_name       = [string]$d.InfName
        }
    }
}
$outdated = @($outdated | Sort-Object -Property age_days -Descending | Select-Object -First 25)

# Official Windows Update Agent COM query for pending Driver updates (read-only!)
$pendingWu = @()
$wuError = $null
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $searchResult = $searcher.Search("IsInstalled=0 and Type='Driver' and IsHidden=0")
    foreach ($upd in $searchResult.Updates) {
        $pendingWu += [ordered]@{
            update_id           = [string]$upd.Identity.UpdateID
            title               = [string]$upd.Title
            driver_class        = [string]$upd.DriverClass
            driver_manufacturer = [string]$upd.DriverManufacturer
            driver_model        = [string]$upd.DriverModel
            driver_ver_date     = if ($upd.DriverVerDate) { ([datetime]$upd.DriverVerDate).ToString("yyyy-MM-dd") } else { "" }
            size_mb             = [math]::Round(([double]$upd.MaxDownloadSize) / 1MB, 1)
            reboot_required     = [bool]$upd.RebootRequired
        }
    }
} catch {
    $wuError = $_.Exception.Message
}

$biosDate = ""
if ($bios.ReleaseDate) {
    try { $biosDate = ([datetime]$bios.ReleaseDate).ToString("yyyy-MM-dd") } catch { }
}

$result = [ordered]@{
    system_manufacturer  = [string]$cs.Manufacturer
    system_model         = [string]$cs.Model
    gpu_names            = $gpus
    bios_version         = [string]$bios.SMBIOSBIOSVersion
    bios_date            = $biosDate
    errored_devices      = $errored
    outdated_drivers     = $outdated
    total_signed_drivers = $allDrivers.Count
    pending_wu_drivers   = $pendingWu
    wu_query_error       = $wuError
}

$result | ConvertTo-Json -Depth 6
