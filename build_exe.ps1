<#
.SYNOPSIS
    Builds a standalone, portable Windows executable for NetPulse without modifying the Windows Registry.
.DESCRIPTION
    Supports two builders:
      - PyInstaller (--onedir): Recommended over --onefile so assets do not unpack into %TEMP% at runtime
        (which frequently triggers false-positive EDR/AV behavioral alerts).
      - Nuitka (--standalone): Compiles Python to native C/binary code for stronger AV/EDR trust.
.EXAMPLE
    .\build_exe.ps1 -Builder pyinstaller
    .\build_exe.ps1 -Builder nuitka
#>
param(
    [ValidateSet('pyinstaller', 'nuitka')][string]$Builder = 'pyinstaller'
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Py = $null
foreach ($cand in @('python', 'py', 'python3')) {
    if (Get-Command $cand -ErrorAction SilentlyContinue) {
        try {
            & $cand -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"
            if ($LASTEXITCODE -eq 0) { $Py = $cand; break }
        } catch { }
    }
}

if (-not $Py) {
    Write-Host "Python 3.8+ is required on the build machine to compile NetPulse.exe." -ForegroundColor Red
    exit 1
}

Write-Host "Building NetPulse using $Builder (zero Registry modifications)..." -ForegroundColor Cyan

if ($Builder -eq 'pyinstaller') {
    & $Py -m PyInstaller --version *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "PyInstaller not found. Install it with: $Py -m pip install pyinstaller" -ForegroundColor Yellow
        exit 1
    }
    # --onedir avoids %TEMP% self-extraction heuristics that trigger EDR/AV false positives
    & $Py -m PyInstaller `
        --noconfirm `
        --clean `
        --onedir `
        --console `
        --name NetPulse `
        --paths src `
        --add-data "src\ui.html;." `
        src\netpulse_launcher.py

    Write-Host ""
    Write-Host "Build complete! Output folder: $Root\dist\NetPulse\" -ForegroundColor Green
    Write-Host "Copy the contents of dist\NetPulse\ (including NetPulse.exe and _internal\) to target PCs, or sign NetPulse.exe with signtool.exe." -ForegroundColor Cyan
}
elseif ($Builder -eq 'nuitka') {
    & $Py -m nuitka --version *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Nuitka not found. Install it with: $Py -m pip install nuitka" -ForegroundColor Yellow
        exit 1
    }
    & $Py -m nuitka `
        --standalone `
        --include-package=netpulse `
        --assume-yes-for-downloads `
        --output-dir=dist_nuitka `
        --output-filename=NetPulse.exe `
        --include-data-files="src\ui.html=ui.html" `
        src\netpulse_launcher.py

    Write-Host ""
    Write-Host "Build complete! Output folder: $Root\dist_nuitka\__main__.dist\" -ForegroundColor Green
}
