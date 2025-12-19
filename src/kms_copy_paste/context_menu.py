"""
Windows Context Menu Shell Extension for KMS encryption/decryption.

This module provides:
1. Registry-based context menu entries for "Paste Encrypted" and "Paste Decrypted"
2. A system tray application for easy access
3. Hotkey support for quick encryption/decryption
"""

import logging
import os
import sys
import subprocess
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# Registry paths for context menu
CONTEXT_MENU_KEY_BASE = r"Software\Classes\*\shell"
DIRECTORY_MENU_KEY_BASE = r"Software\Classes\Directory\shell"
BACKGROUND_MENU_KEY_BASE = r"Software\Classes\Directory\Background\shell"


def get_executable_path() -> str:
    """Get the path to the main executable/script."""
    if getattr(sys, "frozen", False):
        # Running as compiled executable
        return sys.executable
    else:
        # Running as script
        return sys.executable


def get_script_path() -> str:
    """Get the path to the main module."""
    return str(Path(__file__).parent / "main.py")


class ContextMenuManager:
    """
    Manages Windows context menu registration for KMS encryption commands.

    Adds context menu entries that allow users to:
    - Paste encrypted content
    - Paste decrypted content
    """

    MENU_ITEMS = {
        "KMSPasteEncrypted": {
            "display_name": "Paste Encrypted (KMS)",
            "icon": None,  # Optional: path to icon
            "command_arg": "--encrypt-clipboard",
        },
        "KMSPasteDecrypted": {
            "display_name": "Paste Decrypted (KMS)",
            "icon": None,
            "command_arg": "--decrypt-clipboard",
        },
        "KMSConfigure": {
            "display_name": "Configure KMS Copy Paste",
            "icon": None,
            "command_arg": "--configure",
        },
    }

    def __init__(self):
        """Initialize context menu manager."""
        self._check_admin = None

    def is_admin(self) -> bool:
        """Check if running with administrator privileges."""
        if self._check_admin is None:
            try:
                import ctypes
                self._check_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                self._check_admin = False
        return self._check_admin

    def _get_command_string(self, command_arg: str) -> str:
        """Build the command string for registry."""
        python_exe = get_executable_path()
        script_path = get_script_path()

        if getattr(sys, "frozen", False):
            return f'"{python_exe}" {command_arg}'
        else:
            return f'"{python_exe}" "{script_path}" {command_arg}'

    def register_context_menus(self) -> bool:
        """
        Register context menu entries in Windows registry.

        Requires administrator privileges.

        Returns:
            True if registration was successful
        """
        try:
            import winreg

            # Register for all file types
            for menu_id, menu_info in self.MENU_ITEMS.items():
                key_path = f"{CONTEXT_MENU_KEY_BASE}\\{menu_id}"
                command_path = f"{key_path}\\command"

                # Create menu entry
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                    winreg.SetValueEx(key, "", 0, winreg.REG_SZ, menu_info["display_name"])
                    if menu_info.get("icon"):
                        winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, menu_info["icon"])

                # Create command entry
                command = self._get_command_string(menu_info["command_arg"])
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, command_path) as key:
                    winreg.SetValueEx(key, "", 0, winreg.REG_SZ, command)

            # Also register for directory background (right-click in empty space)
            for menu_id, menu_info in self.MENU_ITEMS.items():
                key_path = f"{BACKGROUND_MENU_KEY_BASE}\\{menu_id}"
                command_path = f"{key_path}\\command"

                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                    winreg.SetValueEx(key, "", 0, winreg.REG_SZ, menu_info["display_name"])

                command = self._get_command_string(menu_info["command_arg"])
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, command_path) as key:
                    winreg.SetValueEx(key, "", 0, winreg.REG_SZ, command)

            logger.info("Context menus registered successfully")
            return True

        except ImportError:
            logger.error("winreg module not available (not on Windows)")
            return False
        except PermissionError:
            logger.error("Permission denied. Run as administrator to register context menus.")
            return False
        except Exception as e:
            logger.error(f"Failed to register context menus: {e}")
            return False

    def unregister_context_menus(self) -> bool:
        """
        Remove context menu entries from Windows registry.

        Returns:
            True if removal was successful
        """
        try:
            import winreg

            def delete_key_recursive(root, path):
                """Recursively delete registry key."""
                try:
                    with winreg.OpenKey(root, path, 0, winreg.KEY_ALL_ACCESS) as key:
                        # Delete subkeys first
                        while True:
                            try:
                                subkey = winreg.EnumKey(key, 0)
                                delete_key_recursive(root, f"{path}\\{subkey}")
                            except OSError:
                                break
                    winreg.DeleteKey(root, path)
                except FileNotFoundError:
                    pass

            # Remove from file context menu
            for menu_id in self.MENU_ITEMS.keys():
                delete_key_recursive(
                    winreg.HKEY_CURRENT_USER,
                    f"{CONTEXT_MENU_KEY_BASE}\\{menu_id}"
                )
                delete_key_recursive(
                    winreg.HKEY_CURRENT_USER,
                    f"{BACKGROUND_MENU_KEY_BASE}\\{menu_id}"
                )

            logger.info("Context menus unregistered successfully")
            return True

        except ImportError:
            logger.error("winreg module not available (not on Windows)")
            return False
        except Exception as e:
            logger.error(f"Failed to unregister context menus: {e}")
            return False

    def is_registered(self) -> bool:
        """
        Check if context menus are registered.

        Returns:
            True if menus are registered
        """
        try:
            import winreg

            for menu_id in self.MENU_ITEMS.keys():
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_CURRENT_USER,
                        f"{CONTEXT_MENU_KEY_BASE}\\{menu_id}"
                    ):
                        pass
                except FileNotFoundError:
                    return False
            return True

        except ImportError:
            return False


class SystemTrayApp:
    """
    System tray application for KMS Copy Paste.

    Provides quick access to encryption/decryption via tray icon menu.
    """

    def __init__(self):
        """Initialize system tray application."""
        self._icon = None
        self._clipboard_handler = None

    @property
    def clipboard_handler(self):
        """Get or create clipboard handler."""
        if self._clipboard_handler is None:
            from .clipboard_handler import ClipboardHandler
            self._clipboard_handler = ClipboardHandler()
        return self._clipboard_handler

    def _create_icon(self):
        """Create the tray icon image."""
        try:
            from PIL import Image, ImageDraw

            # Create a simple key icon
            size = 64
            image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
            draw = ImageDraw.Draw(image)

            # Draw a key shape
            # Key head (circle)
            draw.ellipse([10, 10, 35, 35], fill="#4CAF50", outline="#2E7D32", width=2)
            # Key shaft
            draw.rectangle([30, 18, 55, 27], fill="#4CAF50", outline="#2E7D32", width=1)
            # Key teeth
            draw.rectangle([45, 27, 50, 35], fill="#4CAF50")
            draw.rectangle([52, 27, 55, 32], fill="#4CAF50")

            return image
        except ImportError:
            # PIL not available, return None
            return None

    def _show_notification(self, title: str, message: str):
        """Show a system notification."""
        if self._icon:
            self._icon.notify(message, title)

    def _on_encrypt(self, icon=None, item=None):
        """Handle encrypt action from tray menu."""
        result = self.clipboard_handler.encrypt_and_replace()
        if result["success"]:
            self._show_notification(
                "Encryption Complete",
                f"Encrypted {result['original_size']} bytes"
            )
        else:
            self._show_notification(
                "Encryption Failed",
                result.get("error", "Unknown error")
            )

    def _on_decrypt(self, icon=None, item=None):
        """Handle decrypt action from tray menu."""
        result = self.clipboard_handler.decrypt_and_replace()
        if result["success"]:
            self._show_notification(
                "Decryption Complete",
                f"Decrypted to {result['decrypted_size']} bytes"
            )
        else:
            self._show_notification(
                "Decryption Failed",
                result.get("error", "Unknown error")
            )

    def _on_configure(self, icon=None, item=None):
        """Open configuration dialog."""
        from . import config_gui
        config_gui.main()

    def _on_quit(self, icon=None, item=None):
        """Quit the application."""
        if self._icon:
            self._icon.stop()

    def run(self):
        """Run the system tray application."""
        try:
            import pystray
            from pystray import MenuItem as Item

            icon_image = self._create_icon()
            if icon_image is None:
                # Create a simple colored square as fallback
                from PIL import Image
                icon_image = Image.new("RGB", (64, 64), "#4CAF50")

            menu = pystray.Menu(
                Item("Paste Encrypted", self._on_encrypt),
                Item("Paste Decrypted", self._on_decrypt),
                pystray.Menu.SEPARATOR,
                Item("Configure...", self._on_configure),
                pystray.Menu.SEPARATOR,
                Item("Quit", self._on_quit),
            )

            self._icon = pystray.Icon(
                "KMS Copy Paste",
                icon_image,
                "KMS Copy Paste",
                menu,
            )

            logger.info("Starting system tray application")
            self._icon.run()

        except ImportError as e:
            logger.error(f"pystray not available: {e}")
            logger.info("System tray functionality requires pystray and PIL")
            raise


def run_encrypt_clipboard():
    """Run clipboard encryption (called from context menu)."""
    from .clipboard_handler import ClipboardHandler

    handler = ClipboardHandler()
    result = handler.encrypt_and_replace()

    if result["success"]:
        _show_toast("Encryption Complete", f"Encrypted {result['original_size']} bytes")
    else:
        _show_toast("Encryption Failed", result.get("error", "Unknown error"))


def run_decrypt_clipboard():
    """Run clipboard decryption (called from context menu)."""
    from .clipboard_handler import ClipboardHandler

    handler = ClipboardHandler()
    result = handler.decrypt_and_replace()

    if result["success"]:
        _show_toast("Decryption Complete", f"Decrypted to {result['decrypted_size']} bytes")
    else:
        _show_toast("Decryption Failed", result.get("error", "Unknown error"))


def _show_toast(title: str, message: str):
    """Show a Windows toast notification."""
    try:
        from win10toast import ToastNotifier

        toaster = ToastNotifier()
        toaster.show_toast(title, message, duration=3, threaded=True)
    except ImportError:
        # Fall back to message box
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, message, title, 0x40)
        except Exception:
            print(f"{title}: {message}")
