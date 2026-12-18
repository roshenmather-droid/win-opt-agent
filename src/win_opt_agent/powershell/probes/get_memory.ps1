# Read-only probe: Memory, Pagefile, Memory Compression, Top RAM Process Groups, and Startup Entries
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$os = Get-CimInstance Win32_OperatingSystem
$totalKb = [double]$os.TotalVisibleMemorySize
$freeKb = [double]$os.FreePhysicalMemory
$totalGb = [math]::Round($totalKb / 1MB, 2)
$availGb = [math]::Round($freeKb / 1MB, 2)
$usedPct = if ($totalKb -gt 0) { [math]::Round((($totalKb - $freeKb) / $totalKb) * 100, 1) } else { 0.0 }

$pagefiles = @(Get-CimInstance Win32_PageFileUsage)
$pfAlloc = ($pagefiles | Measure-Object -Property AllocatedBaseSize -Sum).Sum
$pfUsed = ($pagefiles | Measure-Object -Property CurrentUsage -Sum).Sum

$mmAgent = $null
try { $mmAgent = Get-MMAgent } catch { }
$sysMain = Get-Service -Name "SysMain" -ErrorAction SilentlyContinue

$ramModules = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
    [ordered]@{
        manufacturer = [string]$_.Manufacturer
        capacity_gb  = [math]::Round(([double]$_.Capacity) / 1GB, 2)
        speed_mhz    = [int]$_.Speed
        slot         = [string]$_.DeviceLocator
    }
})

# Group running processes by name for accurate multi-process app accounting (e.g., Chrome/Edge/Electron)
$procGroups = @(Get-Process | Group-Object -Property ProcessName | ForEach-Object {
    $first = $_.Group | Select-Object -First 1
    $wsMb = [math]::Round((($_.Group | Measure-Object -Property WorkingSet64 -Sum).Sum) / 1MB, 1)
    $pmMb = [math]::Round((($_.Group | Measure-Object -Property PrivateMemorySize64 -Sum).Sum) / 1MB, 1)
    $cpuSec = [math]::Round((($_.Group | Measure-Object -Property CPU -Sum).Sum), 1)
    $handles = [int](($_.Group | Measure-Object -Property HandleCount -Sum).Sum)
    $company = ""
    $path = ""
    try {
        $company = [string]$first.Company
        $path = [string]$first.Path
    } catch { }
    [ordered]@{
        name           = [string]$_.Name
        instance_count = [int]$_.Count
        working_set_mb = $wsMb
        private_mb     = $pmMb
        cpu_seconds    = $cpuSec
        handles        = $handles
        company        = $company
        path           = $path
    }
} | Sort-Object -Property working_set_mb -Descending | Select-Object -First 25)

# Gather Startup items from HKCU and HKLM Run keys
$startupItems = @()
$runPaths = @(
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"; Scope = "HKCU" },
    @{ Path = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"; Scope = "HKLM" },
    @{ Path = "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"; Scope = "HKLM" }
)

foreach ($rp in $runPaths) {
    if (Test-Path $rp.Path) {
        $props = Get-ItemProperty -Path $rp.Path
        $props.PSObject.Properties | Where-Object { $_.Name -notin @("PSPath", "PSParentPath", "PSChildName", "PSDrive", "PSProvider") } | ForEach-Object {
            $startupItems += [ordered]@{
                name          = [string]$_.Name
                command       = [string]$_.Value
                location      = $rp.Path
                registry_path = $rp.Path
                scope         = $rp.Scope
                publisher     = ""
            }
        }
    }
}

$result = [ordered]@{
    total_gb                   = $totalGb
    available_gb               = $availGb
    used_percent               = $usedPct
    pagefile_allocated_mb      = if ($null -ne $pfAlloc) { [double]$pfAlloc } else { 0.0 }
    pagefile_used_mb           = if ($null -ne $pfUsed) { [double]$pfUsed } else { 0.0 }
    memory_compression_enabled = if ($null -ne $mmAgent) { [bool]$mmAgent.MemoryCompression } else { $null }
    sysmain_running            = if ($null -ne $sysMain) { $sysMain.Status -eq "Running" } else { $null }
    ram_modules                = $ramModules
    top_processes              = $procGroups
    startup_items              = $startupItems
}

$result | ConvertTo-Json -Depth 6
