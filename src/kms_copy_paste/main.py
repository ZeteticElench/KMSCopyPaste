"""
Main entry point for KMS Copy Paste.

Handles command-line arguments and dispatches to appropriate functionality.
"""

import argparse
import logging
import sys

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


def setup_argparser() -> argparse.ArgumentParser:
    """Set up command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="kms-paste",
        description="Windows context menu extension for AWS KMS encryption/decryption",
    )

    # Main operation modes
    group = parser.add_mutually_exclusive_group()

    group.add_argument(
        "--encrypt-clipboard",
        action="store_true",
        help="Encrypt current clipboard content",
    )

    group.add_argument(
        "--decrypt-clipboard",
        action="store_true",
        help="Decrypt current clipboard content",
    )

    group.add_argument(
        "--configure",
        action="store_true",
        help="Open configuration GUI",
    )

    group.add_argument(
        "--tray",
        action="store_true",
        help="Run as system tray application",
    )

    group.add_argument(
        "--register",
        action="store_true",
        help="Register context menu entries",
    )

    group.add_argument(
        "--unregister",
        action="store_true",
        help="Unregister context menu entries",
    )

    group.add_argument(
        "--status",
        action="store_true",
        help="Show configuration status",
    )

    # Additional options
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force encryption even if data appears encrypted",
    )

    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress notification popups",
    )

    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug logging",
    )

    return parser


def show_notification(title: str, message: str, quiet: bool = False):
    """Show a notification to the user."""
    if quiet:
        print(f"{title}: {message}")
        return

    try:
        from win10toast import ToastNotifier

        toaster = ToastNotifier()
        toaster.show_toast(title, message, duration=3, threaded=True)
    except ImportError:
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, message, title, 0x40)
        except Exception:
            print(f"{title}: {message}")


def cmd_encrypt_clipboard(args):
    """Handle encrypt clipboard command."""
    from .clipboard_handler import ClipboardHandler
    from .encryption_service import AlreadyEncryptedError

    handler = ClipboardHandler()
    result = handler.encrypt_and_replace(force=args.force)

    if result["success"]:
        show_notification(
            "Encryption Complete",
            f"Encrypted {result['original_size']} bytes to {result['encrypted_size']} bytes",
            args.quiet,
        )
        return 0
    else:
        show_notification("Encryption Failed", result.get("error", "Unknown error"), args.quiet)
        return 1


def cmd_decrypt_clipboard(args):
    """Handle decrypt clipboard command."""
    from .clipboard_handler import ClipboardHandler

    handler = ClipboardHandler()
    result = handler.decrypt_and_replace()

    if result["success"]:
        show_notification(
            "Decryption Complete",
            f"Decrypted {result['original_size']} bytes to {result['decrypted_size']} bytes",
            args.quiet,
        )
        return 0
    else:
        show_notification("Decryption Failed", result.get("error", "Unknown error"), args.quiet)
        return 1


def cmd_configure(args):
    """Handle configure command."""
    from . import config_gui
    config_gui.main()
    return 0


def cmd_tray(args):
    """Handle tray command."""
    from .context_menu import SystemTrayApp

    try:
        app = SystemTrayApp()
        app.run()
        return 0
    except ImportError as e:
        print(f"System tray requires additional dependencies: {e}")
        print("Install with: pip install pystray pillow")
        return 1


def cmd_register(args):
    """Handle register command."""
    from .context_menu import ContextMenuManager

    manager = ContextMenuManager()
    if manager.register_context_menus():
        print("Context menus registered successfully.")
        print("You may need to restart Windows Explorer for changes to take effect.")
        return 0
    else:
        print("Failed to register context menus.")
        return 1


def cmd_unregister(args):
    """Handle unregister command."""
    from .context_menu import ContextMenuManager

    manager = ContextMenuManager()
    if manager.unregister_context_menus():
        print("Context menus unregistered successfully.")
        return 0
    else:
        print("Failed to unregister context menus.")
        return 1


def cmd_status(args):
    """Handle status command."""
    from .credential_manager import CredentialManager
    from .context_menu import ContextMenuManager

    cred_manager = CredentialManager()
    menu_manager = ContextMenuManager()

    print("KMS Copy Paste - Status")
    print("=" * 40)

    # Check credentials
    creds = cred_manager.get_aws_credentials()
    if creds:
        print(f"AWS Credentials: Configured")
        print(f"  Region: {creds.region}")
        print(f"  Access Key: {creds.access_key_id[:8]}...")
    else:
        print("AWS Credentials: Not configured")

    # Check KMS config
    config = cred_manager.get_kms_config()
    if config:
        print(f"KMS Configuration: Configured")
        print(f"  Key ID: {config.key_id}")
        print(f"  Key Type: {config.key_type}")
        print(f"  Algorithm: {config.encryption_algorithm}")
        print(f"  Envelope Threshold: {config.envelope_threshold_bytes} bytes")
    else:
        print("KMS Configuration: Not configured")

    # Check context menus
    if menu_manager.is_registered():
        print("Context Menus: Registered")
    else:
        print("Context Menus: Not registered")

    return 0


def main():
    """Main entry point."""
    parser = setup_argparser()
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    # Dispatch to appropriate command
    if args.encrypt_clipboard:
        return cmd_encrypt_clipboard(args)
    elif args.decrypt_clipboard:
        return cmd_decrypt_clipboard(args)
    elif args.configure:
        return cmd_configure(args)
    elif args.tray:
        return cmd_tray(args)
    elif args.register:
        return cmd_register(args)
    elif args.unregister:
        return cmd_unregister(args)
    elif args.status:
        return cmd_status(args)
    else:
        # Default: show configuration GUI
        return cmd_configure(args)


if __name__ == "__main__":
    sys.exit(main())
