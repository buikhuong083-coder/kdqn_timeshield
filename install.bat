@echo off
chcp 65001 >nul
echo ============================================
echo   KDQN Security - Cai dat
echo   (chay voi quyen admin - se hien UAC)
echo ============================================
cd /d "%~dp0"

REM kiem tra python co san khong
where python >nul 2>nul
if errorlevel 1 (
    echo KHONG TIM THAY PYTHON. Cai Python 3.x truoc.
    pause
    exit /b 1
)

REM chay installer (tu nang quyen neu can)
python "%~dp0install.py"
echo.
echo Hoan tat. Nhan phim bat ky de dong cua so.
pause >nul
