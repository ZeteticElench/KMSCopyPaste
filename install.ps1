# KMS Copy Paste Installation Script for Windows PowerShell
# Run this script as Administrator for best results

Write-Host "================================================" -ForegroundColor Cyan
Write-Host "KMS Copy Paste - Installation" -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan
Write-Host ""

# Check for Python
try {
    $pythonVersion = python --version 2>&1
    Write-Host "Found: $pythonVersion" -ForegroundColor Green
} catch {
    Write-Host "ERROR: Python is not installed or not in PATH." -ForegroundColor Red
    Write-Host "Please install Python 3.10 or later from https://python.org"
    exit 1
}

# Install package
Write-Host "[1/4] Installing Python dependencies..." -ForegroundColor Yellow
try {
    pip install -e . 2>&1 | Out-Null
} catch {
    Write-Host "Installing in user mode..." -ForegroundColor Yellow
    pip install --user -e .
}

Write-Host "[2/4] Installing Windows-specific dependencies..." -ForegroundColor Yellow
pip install pywin32 pystray pillow win10toast 2>&1 | Out-Null

Write-Host "[3/4] Registering context menu entries..." -ForegroundColor Yellow
python -m kms_copy_paste.main --register

Write-Host "[4/4] Installation complete!" -ForegroundColor Green
Write-Host ""
Write-Host "================================================" -ForegroundColor Cyan
Write-Host "Next Steps:" -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan
Write-Host "1. Run 'kms-paste --configure' to set up AWS credentials"
Write-Host "2. Right-click in Windows Explorer to see new menu options"
Write-Host "3. Run 'kms-paste --tray' to start the system tray app"
Write-Host ""
Write-Host "For help: kms-paste --help"
Write-Host "================================================" -ForegroundColor Cyan
