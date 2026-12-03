@echo off
setlocal
title Build NetPulse.exe
cd /d "%~dp0"
set "PY="
for %%P in (py python python3) do if not defined PY (where %%P >nul 2>&1 && %%P -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1 && set "PY=%%P")
if not defined PY (
    echo Python 3.8+ is needed ONLY on this build PC. Install it once: winget install -e --id Python.Python.3.12
    pause
    exit /b 1
)
%PY% -m PyInstaller --version >nul 2>&1 || %PY% -m pip install pyinstaller
%PY% -m PyInstaller --noconfirm --clean --onedir --console --name NetPulse --paths src --add-data "src\ui.html;." src\netpulse_launcher.py
if errorlevel 1 (
    echo Build failed. See the messages above.
    pause
    exit /b 1
)
if exist "NetPulse_Portable" rmdir /s /q "NetPulse_Portable"
xcopy "dist\NetPulse" "NetPulse_Portable" /E /I /Y >nul
copy /Y "Run_NetPulse.bat" "NetPulse_Portable\" >nul
echo.
echo Done. Copy the whole NetPulse_Portable folder to any Windows PC (no Python needed).
echo Double-click NetPulse.exe or Run_NetPulse.bat there.
pause
