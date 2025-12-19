"""
Envelope encryption using AWS Encryption SDK for large data.

This module provides envelope encryption capabilities using the AWS Encryption SDK,
which wraps data encryption keys (DEKs) with AWS KMS customer master keys (CMKs).
"""

import base64
import json
import logging
import struct
from typing import Optional

import aws_encryption_sdk
from aws_encryption_sdk import CommitmentPolicy
from aws_encryption_sdk.identifiers import Algorithm
from aws_encryption_sdk.key_providers.kms import KMSMasterKeyProvider
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .credential_manager import AWSCredentials, KMSConfig
from .kms_client import KMSClient, KMSClientError

logger = logging.getLogger(__name__)

# Magic bytes to identify envelope encrypted data
ENVELOPE_MAGIC = b"KMSCPE01"  # KMS Copy Paste Envelope v01


class EnvelopeEncryptionError(Exception):
    """Custom exception for envelope encryption errors."""
    pass


class EnvelopeEncryption:
    """
    Envelope encryption handler using AWS Encryption SDK.

    For symmetric KMS keys, uses the AWS Encryption SDK directly.
    For asymmetric keys, implements a custom envelope encryption scheme
    since the SDK doesn't support asymmetric keys directly.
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
        self._key_provider = None

    def _get_boto_session(self):
        """Create a boto3 session with stored credentials."""
        import boto3

        session_kwargs = {
            "aws_access_key_id": self.credentials.access_key_id,
            "aws_secret_access_key": self.credentials.secret_access_key,
            "region_name": self.credentials.region,
        }

        if self.credentials.session_token:
            session_kwargs["aws_session_token"] = self.credentials.session_token

        return boto3.Session(**session_kwargs)

    def _get_key_provider(self) -> KMSMasterKeyProvider:
        """Get or create the KMS master key provider."""
        if self._key_provider is None:
            session = self._get_boto_session()
            self._key_provider = KMSMasterKeyProvider(
                key_ids=[self.config.key_id],
                botocore_session=session._session,
            )
        return self._key_provider

    def _get_encryption_client(self):
        """Get or create the AWS Encryption SDK client."""
        if self._encryption_client is None:
            self._encryption_client = aws_encryption_sdk.EncryptionSDKClient(
                commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT
            )
        return self._encryption_client

    def encrypt_symmetric(self, plaintext: bytes, context: Optional[dict] = None) -> bytes:
        """
        Encrypt data using envelope encryption with a symmetric KMS key.

        Uses the AWS Encryption SDK for proper envelope encryption.

        Args:
            plaintext: Data to encrypt
            context: Optional encryption context

        Returns:
            Envelope encrypted ciphertext with magic header
        """
        try:
            client = self._get_encryption_client()
            key_provider = self._get_key_provider()

            ciphertext, header = client.encrypt(
                source=plaintext,
                key_provider=key_provider,
                encryption_context=context or {},
            )

            # Prepend magic bytes to identify envelope encrypted data
            return ENVELOPE_MAGIC + ciphertext

        except Exception as e:
            raise EnvelopeEncryptionError(f"Envelope encryption failed: {e}")

    def decrypt_symmetric(self, ciphertext: bytes) -> bytes:
        """
        Decrypt envelope encrypted data with a symmetric KMS key.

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
            key_provider = self._get_key_provider()

            plaintext, header = client.decrypt(
                source=ciphertext,
                key_provider=key_provider,
            )

            return plaintext

        except EnvelopeEncryptionError:
            raise
        except Exception as e:
            raise EnvelopeEncryptionError(f"Envelope decryption failed: {e}")

    def encrypt_asymmetric(self, plaintext: bytes, context: Optional[dict] = None) -> bytes:
        """
        Encrypt data using envelope encryption with an asymmetric KMS key.

        Since AWS Encryption SDK doesn't support asymmetric keys directly,
        we implement a custom envelope encryption scheme:
        1. Generate a random AES-256 data key
        2. Encrypt the data with AES-GCM using the data key
        3. Encrypt the data key with the asymmetric KMS key
        4. Package everything together

        Args:
            plaintext: Data to encrypt
            context: Optional context (stored as additional authenticated data)

        Returns:
            Envelope encrypted ciphertext
        """
        import os

        try:
            # Generate random data key and nonce
            data_key = os.urandom(32)  # AES-256
            nonce = os.urandom(12)  # GCM nonce

            # Prepare AAD (Additional Authenticated Data)
            aad = json.dumps(context or {}).encode("utf-8")

            # Encrypt data with AES-GCM
            aesgcm = AESGCM(data_key)
            encrypted_data = aesgcm.encrypt(nonce, plaintext, aad)

            # Encrypt the data key with KMS asymmetric key
            encrypted_key = self.kms_client.encrypt(data_key)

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
            raise EnvelopeEncryptionError(f"Asymmetric envelope encryption failed: {e}")

    def decrypt_asymmetric(self, ciphertext: bytes) -> bytes:
        """
        Decrypt envelope encrypted data with an asymmetric KMS key.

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
            raise EnvelopeEncryptionError(f"Asymmetric envelope decryption failed: {e}")

    def encrypt(self, plaintext: bytes, context: Optional[dict] = None) -> bytes:
        """
        Encrypt data using envelope encryption.

        Automatically selects the appropriate method based on key type.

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
        if self.kms_client.is_symmetric_key():
            return self.decrypt_symmetric(ciphertext)
        else:
            return self.decrypt_asymmetric(ciphertext)

    def is_envelope_encrypted(self, data: bytes) -> bool:
        """
        Check if data is envelope encrypted (has magic header).

        Args:
            data: Data to check

        Returns:
            True if data has envelope encryption header
        """
        return data.startswith(ENVELOPE_MAGIC)
