"""
Main encryption service that orchestrates all encryption/decryption operations.

Handles the decision between direct KMS encryption and envelope encryption,
tracks encryption operations, and prevents double encryption.
"""

import base64
import logging
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple

from .credential_manager import CredentialManager, AWSCredentials, KMSConfig
from .kms_client import KMSClient, KMSClientError
from .envelope_encryption import EnvelopeEncryption, EnvelopeEncryptionError, ENVELOPE_MAGIC
from .encryption_tracker import EncryptionTracker, EncryptionRecord

logger = logging.getLogger(__name__)

# Direct KMS encryption limit (4KB)
DIRECT_ENCRYPTION_LIMIT = 4096


class EncryptionMethod(Enum):
    """Encryption method used."""
    DIRECT = "direct"
    ENVELOPE = "envelope"


class EncryptionError(Exception):
    """Custom exception for encryption service errors."""
    pass


class DecryptionError(Exception):
    """Custom exception for decryption service errors."""
    pass


class AlreadyEncryptedError(Exception):
    """Exception raised when trying to encrypt already encrypted data."""

    def __init__(self, record: EncryptionRecord):
        self.record = record
        super().__init__(
            f"Data is already encrypted with key {record.key_id} "
            f"using {record.encryption_algorithm}"
        )


@dataclass
class EncryptionResult:
    """Result of an encryption operation."""
    ciphertext: bytes
    method: EncryptionMethod
    key_id: str
    key_type: str
    algorithm: str
    original_size: int
    encrypted_size: int
    record: Optional[EncryptionRecord] = None

    @property
    def as_base64(self) -> str:
        """Get ciphertext as base64 string."""
        return base64.b64encode(self.ciphertext).decode("utf-8")


@dataclass
class DecryptionResult:
    """Result of a decryption operation."""
    plaintext: bytes
    was_envelope: bool
    key_id: Optional[str] = None
    record: Optional[EncryptionRecord] = None

    @property
    def as_text(self) -> str:
        """Try to decode plaintext as UTF-8 text."""
        try:
            return self.plaintext.decode("utf-8")
        except UnicodeDecodeError:
            return base64.b64encode(self.plaintext).decode("utf-8")


class EncryptionService:
    """
    Main encryption service that handles all encryption/decryption operations.

    Features:
    - Automatic selection of direct vs envelope encryption based on data size
    - Support for symmetric and asymmetric KMS keys
    - Double encryption prevention via tracking database
    - Base64 encoding/decoding for text-safe ciphertext
    """

    def __init__(
        self,
        credential_manager: Optional[CredentialManager] = None,
        tracker: Optional[EncryptionTracker] = None,
        use_dynamodb_tracking: bool = False,
    ):
        """
        Initialize encryption service.

        Args:
            credential_manager: Credential manager instance
            tracker: Encryption tracker instance
            use_dynamodb_tracking: Use DynamoDB for tracking instead of SQLite
        """
        self.credential_manager = credential_manager or CredentialManager()
        self._credentials: Optional[AWSCredentials] = None
        self._config: Optional[KMSConfig] = None
        self._kms_client: Optional[KMSClient] = None
        self._envelope_encryption: Optional[EnvelopeEncryption] = None

        # Initialize tracker
        if tracker:
            self.tracker = tracker
        else:
            creds = self.credential_manager.get_aws_credentials()
            self.tracker = EncryptionTracker(
                use_dynamodb=use_dynamodb_tracking,
                credentials=creds,
            )

    def _ensure_initialized(self) -> Tuple[AWSCredentials, KMSConfig]:
        """Ensure credentials and config are loaded."""
        if self._credentials is None:
            self._credentials = self.credential_manager.get_aws_credentials()
            if self._credentials is None:
                raise EncryptionError(
                    "AWS credentials not configured. "
                    "Please run the configuration tool first."
                )

        if self._config is None:
            self._config = self.credential_manager.get_kms_config()
            if self._config is None:
                raise EncryptionError(
                    "KMS configuration not found. "
                    "Please run the configuration tool first."
                )

        return self._credentials, self._config

    @property
    def kms_client(self) -> KMSClient:
        """Get or create KMS client."""
        if self._kms_client is None:
            creds, config = self._ensure_initialized()
            self._kms_client = KMSClient(creds, config)
        return self._kms_client

    @property
    def envelope_encryption(self) -> EnvelopeEncryption:
        """Get or create envelope encryption handler."""
        if self._envelope_encryption is None:
            creds, config = self._ensure_initialized()
            self._envelope_encryption = EnvelopeEncryption(creds, config)
        return self._envelope_encryption

    def reload_configuration(self) -> None:
        """Reload credentials and configuration from credential manager."""
        self._credentials = None
        self._config = None
        self._kms_client = None
        self._envelope_encryption = None

    def _is_base64(self, data: bytes) -> bool:
        """Check if data looks like base64 encoded."""
        try:
            # Try to decode and re-encode
            decoded = base64.b64decode(data, validate=True)
            return True
        except Exception:
            return False

    def _detect_if_encrypted(self, data: bytes) -> Tuple[bool, Optional[EncryptionRecord]]:
        """
        Detect if data is already encrypted.

        Checks:
        1. If data has envelope magic header
        2. If data hash exists in tracking database as ciphertext
        3. If base64-decoded data has envelope magic or exists in database

        Returns:
            Tuple of (is_encrypted, record)
        """
        # Check for envelope magic header
        if data.startswith(ENVELOPE_MAGIC):
            return True, None

        # Check tracking database
        record = self.tracker.is_already_encrypted(data)
        if record:
            return True, record

        # Check if it's base64 encoded ciphertext
        if self._is_base64(data):
            try:
                decoded = base64.b64decode(data)
                if decoded.startswith(ENVELOPE_MAGIC):
                    return True, None
                record = self.tracker.is_already_encrypted(decoded)
                if record:
                    return True, record
            except Exception:
                pass

        return False, None

    def encrypt(
        self,
        plaintext: bytes,
        force: bool = False,
        context: Optional[dict] = None,
        output_base64: bool = True,
    ) -> EncryptionResult:
        """
        Encrypt data using KMS.

        Automatically selects direct or envelope encryption based on data size
        and key type configuration.

        Args:
            plaintext: Data to encrypt
            force: Force encryption even if data appears encrypted
            context: Optional encryption context
            output_base64: Return base64-encoded ciphertext for text safety

        Returns:
            EncryptionResult with ciphertext and metadata

        Raises:
            AlreadyEncryptedError: If data is already encrypted and force=False
            EncryptionError: If encryption fails
        """
        creds, config = self._ensure_initialized()

        # Check for double encryption
        if not force:
            is_encrypted, record = self._detect_if_encrypted(plaintext)
            if is_encrypted:
                if record:
                    raise AlreadyEncryptedError(record)
                raise EncryptionError(
                    "Data appears to be already encrypted (has encryption header). "
                    "Use force=True to encrypt anyway."
                )

        # Determine encryption method based on size and config
        use_envelope = len(plaintext) > config.envelope_threshold_bytes

        try:
            if use_envelope:
                ciphertext = self.envelope_encryption.encrypt(plaintext, context)
                method = EncryptionMethod.ENVELOPE
            else:
                ciphertext = self.kms_client.encrypt(plaintext, context)
                method = EncryptionMethod.DIRECT
        except (KMSClientError, EnvelopeEncryptionError) as e:
            raise EncryptionError(f"Encryption failed: {e}")

        # Encode as base64 if requested
        if output_base64:
            final_ciphertext = base64.b64encode(ciphertext)
        else:
            final_ciphertext = ciphertext

        # Record encryption in tracker
        record = self.tracker.record(
            plaintext=plaintext,
            ciphertext=final_ciphertext,
            key_id=config.key_id,
            key_type=config.key_type,
            encryption_algorithm=config.encryption_algorithm,
            is_envelope=use_envelope,
            metadata=context,
        )

        return EncryptionResult(
            ciphertext=final_ciphertext,
            method=method,
            key_id=config.key_id,
            key_type=config.key_type,
            algorithm=config.encryption_algorithm,
            original_size=len(plaintext),
            encrypted_size=len(final_ciphertext),
            record=record,
        )

    def decrypt(
        self,
        ciphertext: bytes,
        context: Optional[dict] = None,
        remove_tracking: bool = True,
    ) -> DecryptionResult:
        """
        Decrypt data using KMS.

        Automatically detects if envelope encryption was used.

        Args:
            ciphertext: Data to decrypt (can be base64 encoded)
            context: Optional encryption context
            remove_tracking: Remove tracking record after successful decryption

        Returns:
            DecryptionResult with plaintext and metadata

        Raises:
            DecryptionError: If decryption fails
        """
        self._ensure_initialized()

        # Check tracking database for decryption info
        record = self.tracker.get_decryption_info(ciphertext)

        # Try base64 decode if needed
        decoded_ciphertext = ciphertext
        try:
            if self._is_base64(ciphertext):
                decoded_ciphertext = base64.b64decode(ciphertext)
                # Also check tracking with decoded data
                if not record:
                    record = self.tracker.get_decryption_info(decoded_ciphertext)
        except Exception:
            pass

        # Determine if envelope encryption was used
        is_envelope = decoded_ciphertext.startswith(ENVELOPE_MAGIC)
        if record:
            is_envelope = record.is_envelope

        try:
            if is_envelope:
                plaintext = self.envelope_encryption.decrypt(decoded_ciphertext)
            else:
                plaintext = self.kms_client.decrypt(decoded_ciphertext, context)
        except (KMSClientError, EnvelopeEncryptionError) as e:
            raise DecryptionError(f"Decryption failed: {e}")

        # Remove tracking record if requested
        if remove_tracking:
            self.tracker.remove_after_decryption(ciphertext)
            if ciphertext != decoded_ciphertext:
                self.tracker.remove_after_decryption(decoded_ciphertext)

        return DecryptionResult(
            plaintext=plaintext,
            was_envelope=is_envelope,
            key_id=record.key_id if record else None,
            record=record,
        )

    def encrypt_text(
        self,
        text: str,
        force: bool = False,
        context: Optional[dict] = None,
    ) -> str:
        """
        Encrypt text and return base64-encoded ciphertext.

        Args:
            text: Text to encrypt
            force: Force encryption even if text appears encrypted
            context: Optional encryption context

        Returns:
            Base64-encoded ciphertext string
        """
        plaintext = text.encode("utf-8")
        result = self.encrypt(plaintext, force=force, context=context, output_base64=True)
        return result.ciphertext.decode("utf-8")

    def decrypt_text(
        self,
        ciphertext_text: str,
        context: Optional[dict] = None,
    ) -> str:
        """
        Decrypt base64-encoded ciphertext and return text.

        Args:
            ciphertext_text: Base64-encoded ciphertext string
            context: Optional encryption context

        Returns:
            Decrypted text
        """
        ciphertext = ciphertext_text.encode("utf-8")
        result = self.decrypt(ciphertext, context=context)
        return result.as_text

    def validate_configuration(self) -> bool:
        """
        Validate that KMS configuration is correct and accessible.

        Returns:
            True if configuration is valid
        """
        try:
            return self.kms_client.validate_connection()
        except Exception as e:
            logger.error(f"Configuration validation failed: {e}")
            return False

    def get_key_info(self) -> dict:
        """
        Get information about the configured KMS key.

        Returns:
            Dictionary with key metadata
        """
        try:
            return self.kms_client.get_key_metadata()
        except KMSClientError as e:
            raise EncryptionError(f"Failed to get key info: {e}")
