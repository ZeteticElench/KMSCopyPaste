"""
Envelope encryption using AWS Encryption SDK for large data.

This module provides envelope encryption capabilities using the AWS Encryption SDK,
which wraps data encryption keys (DEKs) with AWS KMS customer master keys (CMKs).

Updated for AWS Encryption SDK v4.x which uses keyrings instead of master key providers.
"""

import base64
import json
import logging
import struct
from typing import Optional

import boto3
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .credential_manager import AWSCredentials, KMSConfig
from .kms_client import KMSClient, KMSClientError

logger = logging.getLogger(__name__)

# Magic bytes to identify envelope encrypted data
ENVELOPE_MAGIC = b"KMSCPE01"  # KMS Copy Paste Envelope v01

# Flag to track if MPL is available
_MPL_AVAILABLE = None


def _check_mpl_available() -> bool:
    """Check if the AWS Cryptographic Material Providers Library is available."""
    global _MPL_AVAILABLE
    if _MPL_AVAILABLE is None:
        try:
            import aws_cryptographic_material_providers  # noqa: F401
            _MPL_AVAILABLE = True
        except ImportError:
            _MPL_AVAILABLE = False
    return _MPL_AVAILABLE


class EnvelopeEncryptionError(Exception):
    """Custom exception for envelope encryption errors."""
    pass


class EnvelopeEncryption:
    """
    Envelope encryption handler using AWS Encryption SDK.

    For symmetric KMS keys, uses the AWS Encryption SDK with keyrings (v4.x API).
    For asymmetric keys, implements a custom envelope encryption scheme
    since the SDK doesn't support asymmetric keys directly.

    If the MPL library is not installed, falls back to custom envelope encryption
    for all key types.
    """

    def __init__(self, credentials: AWSCredentials, config: KMSConfig):
        """
        Initialize envelope encryption with credentials and configuration.

        Args:
            credentials: AWS credentials for authentication
            config: KMS key configuration
        """
        self.credentials = credentials
        self.config = config
        self.kms_client = KMSClient(credentials, config)
        self._encryption_client = None
        self._keyring = None
        self._boto_client = None

    def _get_boto_session(self):
        """Create a boto3 session with stored credentials."""
        session_kwargs = {
            "aws_access_key_id": self.credentials.access_key_id,
            "aws_secret_access_key": self.credentials.secret_access_key,
            "region_name": self.credentials.region,
        }

        if self.credentials.session_token:
            session_kwargs["aws_session_token"] = self.credentials.session_token

        return boto3.Session(**session_kwargs)

    def _get_boto_kms_client(self):
        """Get or create a boto3 KMS client."""
        if self._boto_client is None:
            session = self._get_boto_session()
            self._boto_client = session.client("kms")
        return self._boto_client

    def _get_keyring(self):
        """Get or create the KMS keyring using the Material Providers Library."""
        if self._keyring is None:
            try:
                from aws_cryptographic_material_providers.mpl import (
                    AwsCryptographicMaterialProviders,
                )
                from aws_cryptographic_material_providers.mpl.config import (
                    MaterialProvidersConfig,
                )
                from aws_cryptographic_material_providers.mpl.models import (
                    CreateAwsKmsKeyringInput,
                )

                # Create material providers
                mat_prov = AwsCryptographicMaterialProviders(
                    config=MaterialProvidersConfig()
                )

                # Create KMS keyring
                keyring_input = CreateAwsKmsKeyringInput(
                    kms_key_id=self.config.key_id,
                    kms_client=self._get_boto_kms_client(),
                )
                self._keyring = mat_prov.create_aws_kms_keyring(input=keyring_input)

            except ImportError as e:
                raise EnvelopeEncryptionError(
                    f"AWS Cryptographic Material Providers Library required for SDK encryption. "
                    f"Install with: pip install aws-cryptographic-material-providers\n"
                    f"Error: {e}"
                )

        return self._keyring

    def _get_encryption_client(self):
        """Get or create the AWS Encryption SDK client."""
        if self._encryption_client is None:
            import aws_encryption_sdk
            from aws_encryption_sdk import CommitmentPolicy

            self._encryption_client = aws_encryption_sdk.EncryptionSDKClient(
                commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT
            )
        return self._encryption_client

    def _use_sdk_encryption(self) -> bool:
        """
        Determine if we should use SDK-based encryption.

        Returns True if:
        - Key is symmetric (SDK doesn't support asymmetric)
        - MPL library is available
        """
        if not self.kms_client.is_symmetric_key():
            return False
        return _check_mpl_available()

    def encrypt_with_sdk(self, plaintext: bytes, context: Optional[dict] = None) -> bytes:
        """
        Encrypt data using AWS Encryption SDK with keyrings.

        Args:
            plaintext: Data to encrypt
            context: Optional encryption context

        Returns:
            Envelope encrypted ciphertext with magic header
        """
        try:
            client = self._get_encryption_client()
            keyring = self._get_keyring()

            ciphertext, header = client.encrypt(
                source=plaintext,
                keyring=keyring,
                encryption_context=context or {},
            )

            # Prepend magic bytes to identify envelope encrypted data
            return ENVELOPE_MAGIC + ciphertext

        except Exception as e:
            raise EnvelopeEncryptionError(f"SDK envelope encryption failed: {e}")

    def decrypt_with_sdk(self, ciphertext: bytes) -> bytes:
        """
        Decrypt envelope encrypted data using AWS Encryption SDK.

        Args:
            ciphertext: Envelope encrypted data (with magic header)

        Returns:
            Decrypted plaintext
        """
        try:
            # Verify and remove magic header
            if not ciphertext.startswith(ENVELOPE_MAGIC):
                raise EnvelopeEncryptionError("Invalid envelope encryption format")

            ciphertext = ciphertext[len(ENVELOPE_MAGIC):]

            client = self._get_encryption_client()
            keyring = self._get_keyring()

            plaintext, header = client.decrypt(
                source=ciphertext,
                keyring=keyring,
            )

            return plaintext

        except EnvelopeEncryptionError:
            raise
        except Exception as e:
            raise EnvelopeEncryptionError(f"SDK envelope decryption failed: {e}")

    def encrypt_symmetric(self, plaintext: bytes, context: Optional[dict] = None) -> bytes:
        """
        Encrypt data using envelope encryption with a symmetric KMS key.

        Uses AWS Encryption SDK if MPL is available, otherwise falls back
        to custom envelope encryption.

        Args:
            plaintext: Data to encrypt
            context: Optional encryption context

        Returns:
            Envelope encrypted ciphertext with magic header
        """
        if _check_mpl_available():
            return self.encrypt_with_sdk(plaintext, context)
        else:
            # Fall back to custom envelope encryption
            return self.encrypt_custom(plaintext, context)

    def decrypt_symmetric(self, ciphertext: bytes) -> bytes:
        """
        Decrypt envelope encrypted data with a symmetric KMS key.

        Args:
            ciphertext: Envelope encrypted data (with magic header)

        Returns:
            Decrypted plaintext
        """
        if _check_mpl_available():
            return self.decrypt_with_sdk(ciphertext)
        else:
            return self.decrypt_custom(ciphertext)

    def encrypt_custom(self, plaintext: bytes, context: Optional[dict] = None) -> bytes:
        """
        Custom envelope encryption using KMS GenerateDataKey + AES-GCM.

        Works with both symmetric keys (using GenerateDataKey) and
        asymmetric keys (using direct encryption of random key).

        Args:
            plaintext: Data to encrypt
            context: Optional context (stored as additional authenticated data)

        Returns:
            Envelope encrypted ciphertext
        """
        import os

        try:
            is_symmetric = self.kms_client.is_symmetric_key()

            if is_symmetric:
                # Use GenerateDataKey for symmetric keys
                data_key, encrypted_key = self.kms_client.generate_data_key("AES_256")
            else:
                # Generate random key and encrypt with asymmetric key
                data_key = os.urandom(32)  # AES-256
                encrypted_key = self.kms_client.encrypt(data_key)

            nonce = os.urandom(12)  # GCM nonce

            # Prepare AAD (Additional Authenticated Data)
            aad = json.dumps(context or {}).encode("utf-8")

            # Encrypt data with AES-GCM
            aesgcm = AESGCM(data_key)
            encrypted_data = aesgcm.encrypt(nonce, plaintext, aad)

            # Package format:
            # [MAGIC(8)] [KEY_LEN(4)] [ENCRYPTED_KEY] [NONCE(12)] [AAD_LEN(4)] [AAD] [ENCRYPTED_DATA]
            result = bytearray(ENVELOPE_MAGIC)
            result.extend(struct.pack(">I", len(encrypted_key)))
            result.extend(encrypted_key)
            result.extend(nonce)
            result.extend(struct.pack(">I", len(aad)))
            result.extend(aad)
            result.extend(encrypted_data)

            return bytes(result)

        except Exception as e:
            raise EnvelopeEncryptionError(f"Custom envelope encryption failed: {e}")

    def decrypt_custom(self, ciphertext: bytes) -> bytes:
        """
        Decrypt custom envelope encrypted data.

        Args:
            ciphertext: Envelope encrypted data

        Returns:
            Decrypted plaintext
        """
        try:
            # Verify magic header
            if not ciphertext.startswith(ENVELOPE_MAGIC):
                raise EnvelopeEncryptionError("Invalid envelope encryption format")

            offset = len(ENVELOPE_MAGIC)

            # Read encrypted key length and data
            key_len = struct.unpack(">I", ciphertext[offset:offset + 4])[0]
            offset += 4
            encrypted_key = ciphertext[offset:offset + key_len]
            offset += key_len

            # Read nonce
            nonce = ciphertext[offset:offset + 12]
            offset += 12

            # Read AAD
            aad_len = struct.unpack(">I", ciphertext[offset:offset + 4])[0]
            offset += 4
            aad = ciphertext[offset:offset + aad_len]
            offset += aad_len

            # Read encrypted data
            encrypted_data = ciphertext[offset:]

            # Decrypt the data key with KMS
            data_key = self.kms_client.decrypt(encrypted_key)

            # Decrypt data with AES-GCM
            aesgcm = AESGCM(data_key)
            plaintext = aesgcm.decrypt(nonce, encrypted_data, aad)

            return plaintext

        except EnvelopeEncryptionError:
            raise
        except Exception as e:
            raise EnvelopeEncryptionError(f"Custom envelope decryption failed: {e}")

    def encrypt_asymmetric(self, plaintext: bytes, context: Optional[dict] = None) -> bytes:
        """
        Encrypt data using envelope encryption with an asymmetric KMS key.

        Since AWS Encryption SDK doesn't support asymmetric keys directly,
        we use custom envelope encryption.

        Args:
            plaintext: Data to encrypt
            context: Optional context (stored as additional authenticated data)

        Returns:
            Envelope encrypted ciphertext
        """
        return self.encrypt_custom(plaintext, context)

    def decrypt_asymmetric(self, ciphertext: bytes) -> bytes:
        """
        Decrypt envelope encrypted data with an asymmetric KMS key.

        Args:
            ciphertext: Envelope encrypted data

        Returns:
            Decrypted plaintext
        """
        return self.decrypt_custom(ciphertext)

    def encrypt(self, plaintext: bytes, context: Optional[dict] = None) -> bytes:
        """
        Encrypt data using envelope encryption.

        Automatically selects the appropriate method based on key type
        and available libraries.

        Args:
            plaintext: Data to encrypt
            context: Optional encryption context

        Returns:
            Envelope encrypted ciphertext
        """
        if self.kms_client.is_symmetric_key():
            return self.encrypt_symmetric(plaintext, context)
        else:
            return self.encrypt_asymmetric(plaintext, context)

    def decrypt(self, ciphertext: bytes) -> bytes:
        """
        Decrypt envelope encrypted data.

        Automatically selects the appropriate method based on key type.

        Args:
            ciphertext: Envelope encrypted data

        Returns:
            Decrypted plaintext
        """
        # Try custom format first (works for both symmetric and asymmetric)
        # The custom format and SDK format both start with ENVELOPE_MAGIC
        # but have different internal structures

        if self.kms_client.is_symmetric_key() and _check_mpl_available():
            # Try SDK decryption first for symmetric keys
            try:
                return self.decrypt_with_sdk(ciphertext)
            except EnvelopeEncryptionError:
                # Fall back to custom decryption
                return self.decrypt_custom(ciphertext)
        else:
            return self.decrypt_custom(ciphertext)

    def is_envelope_encrypted(self, data: bytes) -> bool:
        """
        Check if data is envelope encrypted (has magic header).

        Args:
            data: Data to check

        Returns:
            True if data has envelope encryption header
        """
        return data.startswith(ENVELOPE_MAGIC)
