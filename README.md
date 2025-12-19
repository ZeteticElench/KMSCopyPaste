# KMS Copy Paste

A Windows context menu extension for encrypting and decrypting clipboard content using AWS KMS.

## Features

- **Context Menu Integration**: Right-click menu options for "Paste Encrypted" and "Paste Decrypted"
- **AWS KMS Support**: Both symmetric and asymmetric KMS keys
- **Envelope Encryption**: Automatic envelope encryption for large data using AWS Encryption SDK
- **Double Encryption Prevention**: SQLite/DynamoDB tracking to prevent encrypting already-encrypted data
- **Secure Credential Storage**: AWS credentials stored in Windows Credential Manager
- **System Tray App**: Quick access to encryption/decryption via system tray
- **Configuration GUI**: Easy setup through graphical interface

## Requirements

- Windows 10 or later
- Python 3.10 or later
- AWS account with KMS access

## Installation

### Quick Install

1. Clone or download this repository
2. Run `install.bat` as Administrator

Or with PowerShell:
```powershell
.\install.ps1
```

### Manual Install

```bash
pip install -e .
kms-paste --register
```

## Configuration

### 1. Set Up AWS Credentials

Run the configuration GUI:
```bash
kms-paste --configure
```

Or configure via command line by storing credentials in Windows Credential Manager.

### 2. Configure KMS Key

In the configuration GUI:
1. Go to "KMS Configuration" tab
2. Enter your KMS Key ID, Alias, or ARN
3. Select key type (symmetric or asymmetric)
4. Choose encryption algorithm
5. Set envelope encryption threshold

## Usage

### Context Menu

After installation, right-click in Windows Explorer or text fields to see:
- **Paste Encrypted (KMS)**: Encrypt clipboard content
- **Paste Decrypted (KMS)**: Decrypt clipboard content
- **Configure KMS Copy Paste**: Open settings

### Command Line

```bash
# Encrypt clipboard content
kms-paste --encrypt-clipboard

# Decrypt clipboard content
kms-paste --decrypt-clipboard

# Show status
kms-paste --status

# Run system tray app
kms-paste --tray

# Register/unregister context menus
kms-paste --register
kms-paste --unregister
```

### System Tray

Run `kms-paste --tray` to start the system tray application for quick access.

## Encryption Behavior

### Small Data (< 4KB by default)
- Uses direct KMS encryption
- Data is encrypted directly with your KMS key

### Large Data (>= 4KB)
- Uses envelope encryption via AWS Encryption SDK
- A data key is generated and wrapped with your KMS key
- Data is encrypted with AES-256-GCM using the data key

### Asymmetric Keys
For asymmetric KMS keys, a custom envelope encryption scheme is used:
1. Random AES-256 key generated
2. Data encrypted with AES-GCM
3. AES key encrypted with KMS asymmetric key

## Encryption Tracking

To prevent double encryption and track key usage, all encryption operations are logged to:
- **SQLite** (default): Local database at `~/.kms_copy_paste/encryption_tracker.db`
- **DynamoDB** (optional): Cloud-based tracking for multi-device support

## Security Considerations

- AWS credentials are stored in Windows Credential Manager (encrypted by Windows)
- Plaintext data is never written to disk
- Encryption context can be used for additional security
- All ciphertext is base64-encoded for safe clipboard handling

## Project Structure

```
src/kms_copy_paste/
├── __init__.py           # Package initialization
├── main.py               # CLI entry point
├── credential_manager.py # Windows Credential Manager integration
├── kms_client.py         # AWS KMS client wrapper
├── envelope_encryption.py# Envelope encryption handler
├── encryption_tracker.py # SQLite/DynamoDB tracking
├── encryption_service.py # Main encryption service
├── clipboard_handler.py  # Clipboard operations
├── context_menu.py       # Windows context menu registration
└── config_gui.py         # PyQt6 configuration GUI
```

## Troubleshooting

### Context menus not appearing
- Restart Windows Explorer: `taskkill /f /im explorer.exe && start explorer.exe`
- Re-run registration: `kms-paste --register`

### Permission errors
- Run command prompt or PowerShell as Administrator
- Check Windows Credential Manager access

### KMS errors
- Verify AWS credentials are correct
- Check KMS key permissions (kms:Encrypt, kms:Decrypt, kms:GenerateDataKey)
- Ensure region is correct

## License

MIT License
