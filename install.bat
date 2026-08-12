@echo off
chcp 65001 >nul
echo ============================================
echo   KDQN TimeShield - Setup
echo ============================================
cd /d "%~dp0"

REM === Check admin rights (Robust: net session + fsutil) ===
net session >nul 2>&1
if not errorlevel 1 goto :run
fsutil dirty query %systemdrive% >nul 2>&1
if not errorlevel 1 goto :run

echo.
echo Administrator rights required. Requesting UAC...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
echo.
echo If UAC doesn't appear: right-click install.bat - Run as administrator.
pause
exit /b 0

:run
REM === Find system Python (prefer 3.12, avoid 3.14 tkinter issues) ===
set "KPY="
py -3.12 -c "print()" >nul 2>nul
if not errorlevel 1 (
    py -3.12 "%~dp0install.py"
    goto :after_python
)
py -3 -c "print()" >nul 2>nul
if not errorlevel 1 (
    py -3 "%~dp0install.py"
    goto :after_python
)
for %%P in (
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python314\python.exe"
    "%PROGRAMFILES%\Python312\python.exe"
    "%PROGRAMFILES%\Python313\python.exe"
    "%PROGRAMFILES%\Python314\python.exe"
) do (
    if exist %%P (
        "%%P" "%~dp0install.py"
        goto :after_python
    )
)
echo.
echo PYTHON NOT FOUND. Install Python 3.x first from python.org.
pause
exit /b 1

:after_python
set RC=%ERRORLEVEL%
echo.
if %RC%==0 (
    echo Complete. Press any key to close.
) else (
    echo ERROR (code %RC%). See details above.
)
pause >nul
exit /b %RC%
