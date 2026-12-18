# Read-only probe: Running processes (CPU/Handles), Non-Core Services, and Third-Party Scheduled Tasks
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$os = Get-CimInstance Win32_OperatingSystem
$uptimeHours = 0.0
if ($os.LastBootUpTime) {
    $uptimeHours = [math]::Round(((Get-Date) - ([datetime]$os.LastBootUpTime)).TotalHours, 1)
}

$allProcs = @(Get-Process)
$grouped = @($allProcs | Group-Object -Property ProcessName | ForEach-Object {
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
})

$topCpu = @($grouped | Sort-Object -Property cpu_seconds -Descending | Select-Object -First 20)
$highHandles = @($grouped | Where-Object { $_.handles -ge 1500 } | Sort-Object -Property handles -Descending | Select-Object -First 15)

# Services (focus on Automatic or Running services)
$services = @(Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq "Auto" -or $_.State -eq "Running" } | ForEach-Object {
    [ordered]@{
        name         = [string]$_.Name
        display_name = [string]$_.DisplayName
        state        = [string]$_.State
        start_mode   = [string]$_.StartMode
        path_name    = [string]$_.PathName
        description  = [string]$_.Description
    }
})

# Third-party enabled Scheduled Tasks (exclude core \Microsoft\Windows\)
$tasks = @(Get-ScheduledTask | Where-Object {
    $_.State -ne "Disabled" -and $_.TaskPath -notlike "\Microsoft\Windows\*"
} | Select-Object -First 80 | ForEach-Object {
    $exec = ""
    if ($_.Actions -and $_.Actions.Count -gt 0) {
        $exec = [string]$_.Actions[0].Execute
    }
    [ordered]@{
        task_name   = [string]$_.TaskName
        task_path   = [string]$_.TaskPath
        state       = [string]$_.State
        author      = [string]$_.Author
        execute     = $exec
        description = [string]$_.Description
    }
})

$result = [ordered]@{
    total_process_count   = $allProcs.Count
    uptime_hours          = $uptimeHours
    top_cpu_processes     = $topCpu
    high_handle_processes = $highHandles
    services              = $services
    scheduled_tasks       = $tasks
}

$result | ConvertTo-Json -Depth 6
