@echo off
REM KMS Copy Paste Installation Script for Windows
REM Run this script as Administrator for best results

echo ================================================
echo KMS Copy Paste - Installation
echo ================================================
echo.

REM Check for Python
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH.
    echo Please install Python 3.10 or later from https://python.org
    pause
    exit /b 1
)

echo [1/4] Installing Python dependencies...
pip install -e . >nul 2>&1
if errorlevel 1 (
    echo Installing in user mode...
    pip install --user -e .
)

echo [2/4] Installing additional Windows dependencies...
pip install pywin32 pystray pillow win10toast >nul 2>&1

echo [3/4] Registering context menu entries...
python -m kms_copy_paste.main --register

echo [4/4] Installation complete!
echo.
echo ================================================
echo Next Steps:
echo ================================================
echo 1. Run 'kms-paste --configure' to set up AWS credentials
echo 2. Right-click in Windows Explorer to see new menu options
echo 3. Run 'kms-paste --tray' to start the system tray app
echo.
echo For help: kms-paste --help
echo ================================================

pause
