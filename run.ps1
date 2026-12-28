<#
.SYNOPSIS
    One-command launcher for win-opt-agent on Windows 10/11.
.DESCRIPTION
    Checks Python 3.10+, creates an isolated .venv, installs dependencies,
    loads optional .env (GEMINI_API_KEY), and runs the Human-in-the-Loop
    Windows Desktop Optimization Agent.
.EXAMPLE
    .\run.ps1
    Launches the interactive audit & review report in your browser (safe until you confirm actions).
.EXAMPLE
    .\run.ps1 -Mode audit
    Runs a 100% read-only audit and opens the static HTML report.
.EXAMPLE
    .\run.ps1 -Mode optimize -DryRun
    Walks through the full review dialog without modifying anything.
.EXAMPLE
    .\run.ps1 -Mode optimize -Admin
    Relaunches elevated as Administrator so Restore Points, driver updates, and system cleanups work.
#>
[CmdletBinding()]
param(
    [ValidateSet("optimize", "disk", "audit", "rollback")]
    [string]$Mode = "optimize",

    [ValidateSet("web", "cli")]
    [string]$UI = "web",

    [switch]$DryRun,
    [switch]$NoGemini,
    [switch]$Admin,
    [string]$SessionDir = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if ($Admin -and -not (Test-IsAdmin)) {
    Write-Host "[win-opt-agent] Relaunching PowerShell as Administrator..." -ForegroundColor Cyan
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "-Mode", $Mode, "-UI", $UI)
    if ($DryRun) { $argList += "-DryRun" }
    if ($NoGemini) { $argList += "-NoGemini" }
    if ($SessionDir) { $argList += @("-SessionDir", "`"$SessionDir`"") }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  win-opt-agent | Windows Desktop Optimization Agent" -ForegroundColor Cyan
Write-Host "  Human-in-the-Loop: Nothing changes without your approval" -ForegroundColor DarkCyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ""

if (Test-IsAdmin) {
    Write-Host "[OK] Running with Administrator privileges." -ForegroundColor Green
} else {
    Write-Host "[INFO] Running as Standard User (read-only audit & user-level cleanups work)." -ForegroundColor Yellow
    Write-Host "       For System Restore Points, driver updates, and service tweaks, re-run with: .\run.ps1 -Admin" -ForegroundColor Yellow
}

# Locate Python 3.10+
$PythonCmd = $null
foreach ($candidate in @("py -3", "python", "python3")) {
    try {
        $parts = $candidate -split " "
        $verOutput = if ($parts.Length -eq 2) { & $parts[0] $parts[1] --version 2>&1 } else { & $parts[0] --version 2>&1 }
        if ($verOutput -match "Python (\d+)\.(\d+)") {
            $major = [int]$Matches[1]
            $minor = [int]$Matches[2]
            if ($major -ge 3 -and $minor -ge 10) {
                $PythonCmd = $candidate
                Write-Host "[OK] Found $verOutput" -ForegroundColor Green
                break
            }
        }
    } catch { }
}

if (-not $PythonCmd) {
    Write-Host "[ERROR] Python 3.10 or newer is required but was not found." -ForegroundColor Red
    Write-Host "        Install it easily in PowerShell with:" -ForegroundColor Yellow
    Write-Host "          winget install Python.Python.3.12" -ForegroundColor White
    Write-Host "        Or download from: https://www.python.org/downloads/windows/" -ForegroundColor White
    Write-Host "        (Make sure to tick 'Add python.exe to PATH', then reopen this window.)" -ForegroundColor Yellow
    exit 1
}

# Create virtual environment if missing
$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Host "[SETUP] Creating isolated Python virtual environment (.venv)..." -ForegroundColor Cyan
    $parts = $PythonCmd -split " "
    if ($parts.Length -eq 2) {
        & $parts[0] $parts[1] -m venv $VenvDir
    } else {
        & $parts[0] -m venv $VenvDir
    }
    Write-Host "[SETUP] Installing win-opt-agent dependencies..." -ForegroundColor Cyan
    & $VenvPython -m pip install --upgrade pip --quiet
    & $VenvPython -m pip install -e $RepoRoot --quiet
    Write-Host "[OK] Setup complete!" -ForegroundColor Green
}

# Load optional .env file if present
$EnvFile = Join-Path $RepoRoot ".env"
if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith("#") -and $line.Contains("=")) {
            $kv = $line.Split("=", 2)
            $key = $kv[0].Trim()
            $val = $kv[1].Trim().Trim('"').Trim("'")
            if ($key -and $val) {
                [Environment]::SetEnvironmentVariable($key, $val, "Process")
            }
        }
    }
}

# Build CLI arguments
$CliArgs = @("-m", "win_opt_agent.cli", $Mode)
if ($Mode -eq "optimize" -or $Mode -eq "disk") {
    $CliArgs += @("--ui", $UI)
    if ($DryRun) { $CliArgs += "--dry-run" }
    if ($NoGemini) { $CliArgs += "--no-gemini" }
} elseif ($Mode -eq "audit") {
    if ($NoGemini) { $CliArgs += "--no-gemini" }
    $CliArgs += "--open-report"
} elseif ($Mode -eq "rollback") {
    if (-not $SessionDir) {
        Write-Host "[ERROR] Please provide -SessionDir pointing to a session folder under .\sessions\" -ForegroundColor Red
        exit 1
    }
    $CliArgs += $SessionDir
}

Write-Host "[START] Launching win-opt-agent ($Mode)..." -ForegroundColor Cyan
& $VenvPython @CliArgs
