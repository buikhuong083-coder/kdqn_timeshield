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
REM === Find protected all-users Python (prefer 3.12, avoid 3.14 tkinter issues) ===
set "ERRORLEVEL="
set "PYTHONHOME="
set "PYTHONPATH="
set "KPY="
for %%P in (
    "%PROGRAMFILES%\Python312\python.exe"
    "%PROGRAMFILES%\Python313\python.exe"
    "%PROGRAMFILES%\Python311\python.exe"
    "%PROGRAMFILES%\Python310\python.exe"
    "%PROGRAMFILES%\Python39\python.exe"
    "%PROGRAMFILES%\Python38\python.exe"
    "%PROGRAMFILES%\Python314\python.exe"
    "%PROGRAMW6432%\Python312\python.exe"
    "%PROGRAMW6432%\Python313\python.exe"
    "%PROGRAMW6432%\Python311\python.exe"
    "%PROGRAMW6432%\Python310\python.exe"
    "%PROGRAMW6432%\Python39\python.exe"
    "%PROGRAMW6432%\Python38\python.exe"
    "%PROGRAMW6432%\Python314\python.exe"
    "%PROGRAMFILES(X86)%\Python312\python.exe"
    "%PROGRAMFILES(X86)%\Python313\python.exe"
    "%PROGRAMFILES(X86)%\Python311\python.exe"
    "%PROGRAMFILES(X86)%\Python310\python.exe"
    "%PROGRAMFILES(X86)%\Python39\python.exe"
    "%PROGRAMFILES(X86)%\Python38\python.exe"
    "%PROGRAMFILES(X86)%\Python314\python.exe"
) do (
    if exist %%P if exist "%%~dpPpythonw.exe" (
        "%%~P" -I -c "import encodings, tkinter" >nul 2>nul
        if not errorlevel 1 (
            set "KPY=%%~P"
            goto :python_found
        )
    )
)
echo.
echo PYTHON NOT FOUND. Install Python 3.x for all users under Program Files with Tkinter.
pause
exit /b 1

:python_found
"%KPY%" "%~dp0install.py"
if errorlevel 1 goto :python_failed

echo.
echo Complete. Press any key to close.
pause >nul
exit /b 0

:python_failed
echo.
echo ERROR: Installer failed. See details above.
pause >nul
exit /b 1
