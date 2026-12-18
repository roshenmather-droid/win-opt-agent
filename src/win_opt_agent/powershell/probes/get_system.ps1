# Read-only probe: Basic OS, CPU, Admin, and Chassis information
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$battery = Get-CimInstance Win32_Battery | Select-Object -First 1

$result = [ordered]@{
    hostname   = $env:COMPUTERNAME
    os_name    = if ($os.Caption) { $os.Caption.Trim() } else { "Windows" }
    os_version = [string]$os.Version
    os_build   = [string]$os.BuildNumber
    cpu_name   = if ($cpu.Name) { $cpu.Name.Trim() } else { "Unknown CPU" }
    cpu_cores  = if ($cpu.NumberOfLogicalProcessors) { [int]$cpu.NumberOfLogicalProcessors } else { 0 }
    is_admin   = [bool]$isAdmin
    is_laptop  = [bool]($null -ne $battery)
}

$result | ConvertTo-Json -Depth 4
