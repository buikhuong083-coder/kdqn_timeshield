@echo off
chcp 65001 >nul
echo ============================================
echo   KDQN TimeShield - Uninstall
echo ============================================
cd /d "%~dp0"

REM === Check admin rights ===
net session >nul 2>&1
if not errorlevel 1 goto :run
fsutil dirty query %systemdrive% >nul 2>&1
if not errorlevel 1 goto :run

echo.
echo Administrator rights required. Requesting UAC...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
echo.
echo If UAC doesn't appear: right-click uninstall.bat - Run as administrator.
pause
exit /b 0

:run
REM === Find Python 3.12 ===
py -3.12 -c "print()" >nul 2>nul
if not errorlevel 1 (
    echo Uninstalling...
    py -3.12 "%~dp0uninstall.py"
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
        echo Uninstalling...
        "%%P" "%~dp0uninstall.py"
        goto :after_python
    )
)
echo.
echo PYTHON NOT FOUND.
pause
exit /b 1

:after_python
set RC=%ERRORLEVEL%
echo.
if %RC%==0 (
    echo Uninstall complete. Press any key to close.
) else (
    echo ERROR (code %RC%). See details above.
)
pause >nul
exit /b %RC%
