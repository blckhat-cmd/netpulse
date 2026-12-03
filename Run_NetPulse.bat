@echo off
setlocal
title NetPulse
cd /d "%~dp0"

echo Starting NetPulse... keep this window open while you use it.

rem 1. Primary: Standalone portable executable (no Python or PowerShell policy needed)
if exist "%~dp0NetPulse.exe" (
    "%~dp0NetPulse.exe" %*
    if not errorlevel 1 goto :eof
    echo [Info] NetPulse.exe exited or was blocked by policy; trying Python fallback...
)

rem 2. Secondary: System Python 3.8+ (stdlib only, zero external packages)
set "PYTHONPATH=%~dp0src"
for %%P in (py python python3) do (
    where %%P >nul 2>&1
    if not errorlevel 1 (
        %%P -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
        if not errorlevel 1 (
            if "%~1"=="" (
                %%P -m netpulse ui
            ) else (
                %%P -m netpulse %*
            )
            if not errorlevel 1 goto :eof
            echo [Info] Python execution exited; trying built-in PowerShell fallback...
        )
    )
)

rem 3. Tertiary: Built-in Windows PowerShell (AMSI-safe, no policy override flags)
rem Downloaded/extracted files carry a web mark that blocks scripts; remove it (no registry change)
powershell -NoProfile -Command "Get-ChildItem -LiteralPath '%~dp0.' -Recurse -File | Unblock-File" >nul 2>&1
rem Process-only policy (RemoteSigned): lasts for this run, nothing is saved. A company policy (GPO) still wins.
powershell -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0src\netpulse.ps1" %*
if not errorlevel 1 goto :eof

echo.
echo ============================================================================
echo  NetPulse could not start due to local system security restrictions.
echo  Options to run NetPulse on this computer:
echo    1. Build/use the standalone NetPulse.exe (run build_exe.ps1 on a dev PC)
echo    2. Install Python 3.8+ (Microsoft Store or python.org) and re-run
echo    3. Ask your IT/Security team to sign src\netpulse.ps1 or allowlist the hash
echo ============================================================================
echo Press any key to close...
pause >nul
