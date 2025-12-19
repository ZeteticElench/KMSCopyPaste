@echo off
REM KMS Copy Paste Uninstallation Script for Windows

echo ================================================
echo KMS Copy Paste - Uninstallation
echo ================================================
echo.

echo [1/2] Removing context menu entries...
python -m kms_copy_paste.main --unregister

echo [2/2] Uninstalling Python package...
pip uninstall -y kms-copy-paste

echo.
echo Uninstallation complete!
echo Note: AWS credentials stored in Windows Credential Manager
echo       were NOT removed. Remove them manually if needed.
echo.

pause
