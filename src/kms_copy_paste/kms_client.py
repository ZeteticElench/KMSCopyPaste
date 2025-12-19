"""
AWS KMS client wrapper for encryption and decryption operations.

Supports both symmetric and asymmetric KMS keys with automatic
detection based on configuration.
"""

import base64
import logging
from typing import Optional, Tuple

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from .credential_manager import AWSCredentials, KMSConfig

logger = logging.getLogger(__name__)

# Asymmetric encryption algorithms supported by KMS
ASYMMETRIC_ALGORITHMS = [
    "RSAES_OAEP_SHA_1",
    "RSAES_OAEP_SHA_256",
    "SM2PKE",  # China regions only
]


class KMSClientError(Exception):
    """Custom exception for KMS client errors."""
    pass


class KMSClient:
    """
    AWS KMS client wrapper for encryption and decryption.

    Supports both symmetric and asymmetric keys with automatic
    algorithm detection and error handling.
    """

    def __init__(self, credentials: AWSCredentials, config: KMSConfig):
        """
        Initialize KMS client with credentials and configuration.

        Args:
            credentials: AWS credentials for authentication
            config: KMS key configuration
        """
        self.credentials = credentials
        self.config = config
        self._client = None
        self._key_metadata = None

    @property
    def client(self):
        """Lazy-load the boto3 KMS client."""
        if self._client is None:
            boto_config = Config(
                region_name=self.credentials.region,
                retries={"max_attempts": 3, "mode": "standard"},
            )

            session_kwargs = {
                "aws_access_key_id": self.credentials.access_key_id,
                "aws_secret_access_key": self.credentials.secret_access_key,
                "region_name": self.credentials.region,
            }

            if self.credentials.session_token:
                session_kwargs["aws_session_token"] = self.credentials.session_token

            session = boto3.Session(**session_kwargs)
            self._client = session.client("kms", config=boto_config)

        return self._client

    def get_key_metadata(self) -> dict:
        """
        Get metadata about the configured KMS key.

        Returns:
            Key metadata dictionary

        Raises:
            KMSClientError: If key metadata cannot be retrieved
        """
        if self._key_metadata is None:
            try:
                response = self.client.describe_key(KeyId=self.config.key_id)
                self._key_metadata = response["KeyMetadata"]
            except ClientError as e:
                raise KMSClientError(f"Failed to get key metadata: {e}")

        return self._key_metadata

    def is_symmetric_key(self) -> bool:
        """
        Check if the configured key is symmetric.

        Returns:
            True if the key is symmetric, False otherwise
        """
        if self.config.key_type == "symmetric":
            return True

        try:
            metadata = self.get_key_metadata()
            return metadata.get("KeySpec", "").startswith("SYMMETRIC")
        except KMSClientError:
            # Fall back to config setting
            return self.config.key_type == "symmetric"

    def encrypt(self, plaintext: bytes, context: Optional[dict] = None) -> bytes:
        """
        Encrypt data using KMS.

        For symmetric keys, uses the Encrypt API directly.
        For asymmetric keys, uses the Encrypt API with the specified algorithm.

        Args:
            plaintext: Data to encrypt (max 4096 bytes for direct KMS encryption)
            context: Optional encryption context (symmetric keys only)

        Returns:
            Encrypted ciphertext

        Raises:
            KMSClientError: If encryption fails
        """
        try:
            params = {
                "KeyId": self.config.key_id,
                "Plaintext": plaintext,
            }

            if self.is_symmetric_key():
                if context:
                    params["EncryptionContext"] = context
            else:
                # Asymmetric encryption
                params["EncryptionAlgorithm"] = self.config.encryption_algorithm

            response = self.client.encrypt(**params)
            return response["CiphertextBlob"]

        except ClientError as e:
            error_code = e.response.get("Error", {}).get("Code", "Unknown")
            if error_code == "ValidationException":
                raise KMSClientError(
                    "Data too large for direct KMS encryption. "
                    "Use envelope encryption for data larger than 4KB."
                )
            raise KMSClientError(f"Encryption failed: {e}")

    def decrypt(self, ciphertext: bytes, context: Optional[dict] = None) -> bytes:
        """
        Decrypt data using KMS.

        Args:
            ciphertext: Data to decrypt
            context: Optional encryption context (must match encryption context)

        Returns:
            Decrypted plaintext

        Raises:
            KMSClientError: If decryption fails
        """
        try:
            params = {
                "KeyId": self.config.key_id,
                "CiphertextBlob": ciphertext,
            }

            if self.is_symmetric_key():
                if context:
                    params["EncryptionContext"] = context
            else:
                # Asymmetric decryption
                params["EncryptionAlgorithm"] = self.config.encryption_algorithm

            response = self.client.decrypt(**params)
            return response["Plaintext"]

        except ClientError as e:
            error_code = e.response.get("Error", {}).get("Code", "Unknown")
            if error_code == "InvalidCiphertextException":
                raise KMSClientError(
                    "Invalid ciphertext or wrong encryption context. "
                    "The data may have been encrypted with a different key."
                )
            raise KMSClientError(f"Decryption failed: {e}")

    def generate_data_key(self, key_spec: str = "AES_256") -> Tuple[bytes, bytes]:
        """
        Generate a data key for envelope encryption (symmetric keys only).

        Args:
            key_spec: Key specification (AES_256 or AES_128)

        Returns:
            Tuple of (plaintext_key, encrypted_key)

        Raises:
            KMSClientError: If key generation fails or key is asymmetric
        """
        if not self.is_symmetric_key():
            raise KMSClientError(
                "Data key generation is only supported for symmetric KMS keys. "
                "For asymmetric keys, use the encryption SDK with a different approach."
            )

        try:
            response = self.client.generate_data_key(
                KeyId=self.config.key_id,
                KeySpec=key_spec,
            )
            return response["Plaintext"], response["CiphertextBlob"]

        except ClientError as e:
            raise KMSClientError(f"Failed to generate data key: {e}")

    def validate_connection(self) -> bool:
        """
        Validate that the KMS client can connect and access the key.

        Returns:
            True if connection is valid

        Raises:
            KMSClientError: If validation fails
        """
        try:
            self.get_key_metadata()
            return True
        except Exception as e:
            raise KMSClientError(f"Connection validation failed: {e}")

    def get_public_key(self) -> bytes:
        """
        Get the public key for an asymmetric KMS key.

        Returns:
            Public key in DER format

        Raises:
            KMSClientError: If the key is symmetric or retrieval fails
        """
        if self.is_symmetric_key():
            raise KMSClientError("Cannot get public key for symmetric keys")

        try:
            response = self.client.get_public_key(KeyId=self.config.key_id)
            return response["PublicKey"]
        except ClientError as e:
            raise KMSClientError(f"Failed to get public key: {e}")
