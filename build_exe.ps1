<#
.SYNOPSIS
    Builds a single standalone Windows executable (dist\win-opt-agent.exe)
    and signs it with a local Authenticode Code Signing certificate.
.DESCRIPTION
    Creates one clean executable so you only approve ONE signed .exe in Bitdefender
    (instead of Python + multiple scripts). Run as Administrator to automatically
    install the local signing certificate into Trusted Root & Trusted Publishers.
.EXAMPLE
    .\build_exe.ps1
#>
[CmdletBinding()]
param(
    [switch]$SkipSign
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "  win-opt-agent | Standalone Signed Executable Builder (.exe)" -ForegroundColor Cyan
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Locate Python 3.10+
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
    Write-Host "[ERROR] Python 3.10+ not found. Install via: winget install Python.Python.3.12" -ForegroundColor Red
    exit 1
}

# 2. Ensure .venv & PyInstaller
$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Host "[SETUP] Creating .venv..." -ForegroundColor Cyan
    $parts = $PythonCmd -split " "
    if ($parts.Length -eq 2) {
        & $parts[0] $parts[1] -m venv $VenvDir
    } else {
        & $parts[0] -m venv $VenvDir
    }
}

Write-Host "[SETUP] Installing win-opt-agent + PyInstaller..." -ForegroundColor Cyan
& $VenvPython -m pip install --upgrade pip --quiet
& $VenvPython -m pip install -e $RepoRoot pyinstaller --quiet

# 3. Build single-file win-opt-agent.exe
$EntryScript = Join-Path $RepoRoot "src\win_opt_agent\cli.py"
Write-Host "[BUILD] Compiling dist\win-opt-agent.exe (this takes ~30 seconds)..." -ForegroundColor Cyan

& $VenvPython -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --console `
    --name "win-opt-agent" `
    --paths (Join-Path $RepoRoot "src") `
    --hidden-import "pydantic" `
    --hidden-import "rich" `
    --hidden-import "psutil" `
    $EntryScript

$ExePath = Join-Path $RepoRoot "dist\win-opt-agent.exe"
if (-not (Test-Path $ExePath)) {
    Write-Host "[ERROR] Build failed: dist\win-opt-agent.exe was not created." -ForegroundColor Red
    exit 1
}

# Copy .env next to the exe if user configured GEMINI_API_KEY
$EnvSrc = Join-Path $RepoRoot ".env"
if (Test-Path $EnvSrc) {
    Copy-Item -Path $EnvSrc -Destination (Join-Path $RepoRoot "dist\.env") -Force
}

Write-Host "[OK] Built executable: $ExePath" -ForegroundColor Green

# 4. Local Authenticode Code Signing
if (-not $SkipSign) {
    $certSubject = "CN=win-opt-agent Local Code Signing"
    $cert = Get-ChildItem -Path Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -eq $certSubject } | Select-Object -First 1

    if (-not $cert) {
        Write-Host "[SIGN] Creating local Authenticode Code Signing certificate..." -ForegroundColor Cyan
        $cert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $certSubject `
            -FriendlyName "win-opt-agent Local Code Signing" `
            -CertStoreLocation "Cert:\CurrentUser\My" `
            -NotAfter (Get-Date).AddYears(5)
    }

    if (Test-IsAdmin) {
        Write-Host "[SIGN] Installing certificate into Trusted Root & Trusted Publishers for this PC..." -ForegroundColor Cyan
        $cerPath = Join-Path $RepoRoot "dist\win-opt-agent-local-cert.cer"
        Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
        Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
        Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
        Remove-Item -Path $cerPath -Force -ErrorAction SilentlyContinue
    } else {
        Write-Host "[WARN] Run Build-Signed-Exe.bat as Administrator to auto-trust the local certificate on this PC." -ForegroundColor Yellow
    }

    Write-Host "[SIGN] Signing dist\win-opt-agent.exe..." -ForegroundColor Cyan
    $sig = $null
    try {
        $sig = Set-AuthenticodeSignature -FilePath $ExePath -Certificate $cert -HashAlgorithm SHA256 -TimestampServer "http://timestamp.digicert.com" -ErrorAction Stop
    } catch {
        $sig = Set-AuthenticodeSignature -FilePath $ExePath -Certificate $cert -HashAlgorithm SHA256
    }

    $verify = Get-AuthenticodeSignature -FilePath $ExePath
    Write-Host "[SIGN] Signature status: $($verify.Status) ($($verify.SignerCertificate.Subject))" -ForegroundColor Green
}

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  READY! Your standalone executable is at:" -ForegroundColor Green
Write-Host "  $ExePath" -ForegroundColor White
Write-Host ""
Write-Host "  Bitdefender 1-Time Approval (add ONLY this single .exe):" -ForegroundColor Yellow
Write-Host "  1. Bitdefender -> Protection -> Antivirus -> Manage Exceptions -> Add: $ExePath" -ForegroundColor White
Write-Host "  2. Bitdefender -> Protection -> Advanced Threat Defense -> Manage Exceptions -> Add: $ExePath" -ForegroundColor White
Write-Host "  3. Right-click win-opt-agent.exe -> Run as administrator!" -ForegroundColor White
Write-Host "==============================================================" -ForegroundColor Green
