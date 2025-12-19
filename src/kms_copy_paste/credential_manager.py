"""
Windows Credential Manager integration for storing AWS credentials securely.
"""

import json
import logging
from dataclasses import dataclass
from typing import Optional

import keyring

logger = logging.getLogger(__name__)

# Credential namespace for this application
CREDENTIAL_NAMESPACE = "KMSCopyPaste"
AWS_CREDENTIALS_KEY = "aws_credentials"
KMS_CONFIG_KEY = "kms_config"


@dataclass
class AWSCredentials:
    """AWS credentials container."""
    access_key_id: str
    secret_access_key: str
    region: str = "us-east-1"
    session_token: Optional[str] = None

    def to_dict(self) -> dict:
        """Convert to dictionary for storage."""
        return {
            "access_key_id": self.access_key_id,
            "secret_access_key": self.secret_access_key,
            "region": self.region,
            "session_token": self.session_token,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "AWSCredentials":
        """Create from dictionary."""
        return cls(
            access_key_id=data["access_key_id"],
            secret_access_key=data["secret_access_key"],
            region=data.get("region", "us-east-1"),
            session_token=data.get("session_token"),
        )


@dataclass
class KMSConfig:
    """KMS configuration container."""
    key_id: str  # KMS Key ID or ARN
    key_type: str = "symmetric"  # "symmetric" or "asymmetric"
    encryption_algorithm: str = "SYMMETRIC_DEFAULT"  # For asymmetric: RSAES_OAEP_SHA_256, etc.
    envelope_threshold_bytes: int = 4096  # Use envelope encryption above this size

    def to_dict(self) -> dict:
        """Convert to dictionary for storage."""
        return {
            "key_id": self.key_id,
            "key_type": self.key_type,
            "encryption_algorithm": self.encryption_algorithm,
            "envelope_threshold_bytes": self.envelope_threshold_bytes,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "KMSConfig":
        """Create from dictionary."""
        return cls(
            key_id=data["key_id"],
            key_type=data.get("key_type", "symmetric"),
            encryption_algorithm=data.get("encryption_algorithm", "SYMMETRIC_DEFAULT"),
            envelope_threshold_bytes=data.get("envelope_threshold_bytes", 4096),
        )


class CredentialManager:
    """
    Manages AWS credentials and KMS configuration using Windows Credential Manager.

    Uses the keyring library which provides a cross-platform interface to the
    system's credential storage, including Windows Credential Manager.
    """

    def __init__(self, namespace: str = CREDENTIAL_NAMESPACE):
        self.namespace = namespace

    def store_aws_credentials(self, credentials: AWSCredentials) -> None:
        """
        Store AWS credentials in Windows Credential Manager.

        Args:
            credentials: AWS credentials to store
        """
        try:
            data = json.dumps(credentials.to_dict())
            keyring.set_password(self.namespace, AWS_CREDENTIALS_KEY, data)
            logger.info("AWS credentials stored successfully")
        except Exception as e:
            logger.error(f"Failed to store AWS credentials: {e}")
            raise

    def get_aws_credentials(self) -> Optional[AWSCredentials]:
        """
        Retrieve AWS credentials from Windows Credential Manager.

        Returns:
            AWS credentials if found, None otherwise
        """
        try:
            data = keyring.get_password(self.namespace, AWS_CREDENTIALS_KEY)
            if data:
                return AWSCredentials.from_dict(json.loads(data))
            return None
        except Exception as e:
            logger.error(f"Failed to retrieve AWS credentials: {e}")
            return None

    def delete_aws_credentials(self) -> bool:
        """
        Delete AWS credentials from Windows Credential Manager.

        Returns:
            True if deleted successfully, False otherwise
        """
        try:
            keyring.delete_password(self.namespace, AWS_CREDENTIALS_KEY)
            logger.info("AWS credentials deleted successfully")
            return True
        except keyring.errors.PasswordDeleteError:
            logger.warning("No AWS credentials found to delete")
            return False
        except Exception as e:
            logger.error(f"Failed to delete AWS credentials: {e}")
            return False

    def store_kms_config(self, config: KMSConfig) -> None:
        """
        Store KMS configuration in Windows Credential Manager.

        Args:
            config: KMS configuration to store
        """
        try:
            data = json.dumps(config.to_dict())
            keyring.set_password(self.namespace, KMS_CONFIG_KEY, data)
            logger.info("KMS configuration stored successfully")
        except Exception as e:
            logger.error(f"Failed to store KMS configuration: {e}")
            raise

    def get_kms_config(self) -> Optional[KMSConfig]:
        """
        Retrieve KMS configuration from Windows Credential Manager.

        Returns:
            KMS configuration if found, None otherwise
        """
        try:
            data = keyring.get_password(self.namespace, KMS_CONFIG_KEY)
            if data:
                return KMSConfig.from_dict(json.loads(data))
            return None
        except Exception as e:
            logger.error(f"Failed to retrieve KMS configuration: {e}")
            return None

    def delete_kms_config(self) -> bool:
        """
        Delete KMS configuration from Windows Credential Manager.

        Returns:
            True if deleted successfully, False otherwise
        """
        try:
            keyring.delete_password(self.namespace, KMS_CONFIG_KEY)
            logger.info("KMS configuration deleted successfully")
            return True
        except keyring.errors.PasswordDeleteError:
            logger.warning("No KMS configuration found to delete")
            return False
        except Exception as e:
            logger.error(f"Failed to delete KMS configuration: {e}")
            return False

    def has_valid_configuration(self) -> bool:
        """
        Check if valid AWS credentials and KMS configuration exist.

        Returns:
            True if both credentials and config are present
        """
        return self.get_aws_credentials() is not None and self.get_kms_config() is not None
