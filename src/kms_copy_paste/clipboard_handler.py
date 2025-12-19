"""
Clipboard handling for Windows.

Provides functions to read from and write to the Windows clipboard,
with support for both text and binary data.
"""

import base64
import logging
from typing import Optional, Union

logger = logging.getLogger(__name__)


class ClipboardError(Exception):
    """Exception raised for clipboard operations."""
    pass


def _get_clipboard_win32() -> Optional[str]:
    """Get clipboard content using win32clipboard."""
    try:
        import win32clipboard
        import win32con

        win32clipboard.OpenClipboard()
        try:
            if win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
                data = win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT)
                return data
            elif win32clipboard.IsClipboardFormatAvailable(win32con.CF_TEXT):
                data = win32clipboard.GetClipboardData(win32con.CF_TEXT)
                if isinstance(data, bytes):
                    return data.decode("utf-8", errors="replace")
                return data
        finally:
            win32clipboard.CloseClipboard()
    except ImportError:
        return None
    except Exception as e:
        logger.error(f"win32clipboard error: {e}")
        return None
    return None


def _set_clipboard_win32(text: str) -> bool:
    """Set clipboard content using win32clipboard."""
    try:
        import win32clipboard
        import win32con

        win32clipboard.OpenClipboard()
        try:
            win32clipboard.EmptyClipboard()
            win32clipboard.SetClipboardData(win32con.CF_UNICODETEXT, text)
            return True
        finally:
            win32clipboard.CloseClipboard()
    except ImportError:
        return False
    except Exception as e:
        logger.error(f"win32clipboard error: {e}")
        return False


def _get_clipboard_pyperclip() -> Optional[str]:
    """Get clipboard content using pyperclip."""
    try:
        import pyperclip
        return pyperclip.paste()
    except ImportError:
        return None
    except Exception as e:
        logger.error(f"pyperclip error: {e}")
        return None


def _set_clipboard_pyperclip(text: str) -> bool:
    """Set clipboard content using pyperclip."""
    try:
        import pyperclip
        pyperclip.copy(text)
        return True
    except ImportError:
        return False
    except Exception as e:
        logger.error(f"pyperclip error: {e}")
        return False


def get_clipboard_text() -> str:
    """
    Get text content from clipboard.

    Returns:
        Clipboard text content

    Raises:
        ClipboardError: If clipboard cannot be accessed
    """
    # Try win32clipboard first (best Windows support)
    result = _get_clipboard_win32()
    if result is not None:
        return result

    # Fall back to pyperclip
    result = _get_clipboard_pyperclip()
    if result is not None:
        return result

    raise ClipboardError("Failed to access clipboard. No clipboard backend available.")


def set_clipboard_text(text: str) -> None:
    """
    Set text content to clipboard.

    Args:
        text: Text to copy to clipboard

    Raises:
        ClipboardError: If clipboard cannot be accessed
    """
    # Try win32clipboard first
    if _set_clipboard_win32(text):
        return

    # Fall back to pyperclip
    if _set_clipboard_pyperclip(text):
        return

    raise ClipboardError("Failed to set clipboard. No clipboard backend available.")


def get_clipboard_bytes() -> bytes:
    """
    Get clipboard content as bytes.

    If content is text, encodes as UTF-8.
    If content looks like base64, decodes it.

    Returns:
        Clipboard content as bytes
    """
    text = get_clipboard_text()
    return text.encode("utf-8")


def set_clipboard_bytes(data: bytes, as_base64: bool = True) -> None:
    """
    Set bytes content to clipboard.

    Args:
        data: Bytes to copy to clipboard
        as_base64: Encode as base64 for text safety
    """
    if as_base64:
        text = base64.b64encode(data).decode("utf-8")
    else:
        # Try UTF-8 decode, fall back to base64
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = base64.b64encode(data).decode("utf-8")

    set_clipboard_text(text)


class ClipboardHandler:
    """
    High-level clipboard handler with encryption integration.

    Provides methods to encrypt/decrypt clipboard content directly.
    """

    def __init__(self, encryption_service=None):
        """
        Initialize clipboard handler.

        Args:
            encryption_service: EncryptionService instance (lazy loaded if not provided)
        """
        self._encryption_service = encryption_service

    @property
    def encryption_service(self):
        """Get or create encryption service."""
        if self._encryption_service is None:
            from .encryption_service import EncryptionService
            self._encryption_service = EncryptionService()
        return self._encryption_service

    def get_content(self) -> str:
        """Get current clipboard content as text."""
        return get_clipboard_text()

    def set_content(self, text: str) -> None:
        """Set clipboard content."""
        set_clipboard_text(text)

    def encrypt_and_replace(self, force: bool = False) -> dict:
        """
        Encrypt current clipboard content and replace with ciphertext.

        Args:
            force: Force encryption even if content appears encrypted

        Returns:
            Dictionary with operation details
        """
        from .encryption_service import AlreadyEncryptedError, EncryptionError

        content = self.get_content()
        if not content:
            return {
                "success": False,
                "error": "Clipboard is empty",
            }

        try:
            encrypted = self.encryption_service.encrypt_text(content, force=force)
            self.set_content(encrypted)

            return {
                "success": True,
                "original_size": len(content),
                "encrypted_size": len(encrypted),
                "method": "encrypted",
            }
        except AlreadyEncryptedError as e:
            return {
                "success": False,
                "error": "Content is already encrypted",
                "key_id": e.record.key_id if e.record else None,
            }
        except EncryptionError as e:
            return {
                "success": False,
                "error": str(e),
            }

    def decrypt_and_replace(self) -> dict:
        """
        Decrypt current clipboard content and replace with plaintext.

        Returns:
            Dictionary with operation details
        """
        from .encryption_service import DecryptionError

        content = self.get_content()
        if not content:
            return {
                "success": False,
                "error": "Clipboard is empty",
            }

        try:
            decrypted = self.encryption_service.decrypt_text(content)
            self.set_content(decrypted)

            return {
                "success": True,
                "original_size": len(content),
                "decrypted_size": len(decrypted),
                "method": "decrypted",
            }
        except DecryptionError as e:
            return {
                "success": False,
                "error": str(e),
            }

    def paste_encrypted(self, target_text: str, force: bool = False) -> str:
        """
        Encrypt text for pasting.

        Args:
            target_text: Text to encrypt
            force: Force encryption

        Returns:
            Encrypted text ready to paste
        """
        return self.encryption_service.encrypt_text(target_text, force=force)

    def paste_decrypted(self, ciphertext: str) -> str:
        """
        Decrypt ciphertext for pasting.

        Args:
            ciphertext: Encrypted text

        Returns:
            Decrypted text ready to paste
        """
        return self.encryption_service.decrypt_text(ciphertext)
