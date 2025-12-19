"""
Encryption tracking database for preventing double encryption and recording key usage.

Supports both SQLite (local) and DynamoDB (cloud) backends.
"""

import hashlib
import json
import logging
import os
import sqlite3
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional, List

logger = logging.getLogger(__name__)

# Default local database path
DEFAULT_DB_PATH = Path.home() / ".kms_copy_paste" / "encryption_tracker.db"


@dataclass
class EncryptionRecord:
    """Record of an encryption operation."""
    data_hash: str  # SHA-256 hash of original plaintext
    ciphertext_hash: str  # SHA-256 hash of ciphertext
    key_id: str  # KMS key ID or ARN used
    key_type: str  # "symmetric" or "asymmetric"
    encryption_algorithm: str  # Algorithm used
    is_envelope: bool  # Whether envelope encryption was used
    encrypted_at: datetime
    data_size: int  # Size of original data in bytes
    metadata: Optional[dict] = None

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "data_hash": self.data_hash,
            "ciphertext_hash": self.ciphertext_hash,
            "key_id": self.key_id,
            "key_type": self.key_type,
            "encryption_algorithm": self.encryption_algorithm,
            "is_envelope": self.is_envelope,
            "encrypted_at": self.encrypted_at.isoformat(),
            "data_size": self.data_size,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "EncryptionRecord":
        """Create from dictionary."""
        return cls(
            data_hash=data["data_hash"],
            ciphertext_hash=data["ciphertext_hash"],
            key_id=data["key_id"],
            key_type=data["key_type"],
            encryption_algorithm=data["encryption_algorithm"],
            is_envelope=data["is_envelope"],
            encrypted_at=datetime.fromisoformat(data["encrypted_at"]),
            data_size=data["data_size"],
            metadata=data.get("metadata"),
        )


def compute_data_hash(data: bytes) -> str:
    """Compute SHA-256 hash of data."""
    return hashlib.sha256(data).hexdigest()


class EncryptionTrackerBackend(ABC):
    """Abstract base class for encryption tracking backends."""

    @abstractmethod
    def record_encryption(self, record: EncryptionRecord) -> None:
        """Record an encryption operation."""
        pass

    @abstractmethod
    def find_by_plaintext_hash(self, data_hash: str) -> Optional[EncryptionRecord]:
        """Find record by plaintext hash."""
        pass

    @abstractmethod
    def find_by_ciphertext_hash(self, ciphertext_hash: str) -> Optional[EncryptionRecord]:
        """Find record by ciphertext hash."""
        pass

    @abstractmethod
    def delete_record(self, ciphertext_hash: str) -> bool:
        """Delete a record by ciphertext hash."""
        pass

    @abstractmethod
    def get_records_by_key(self, key_id: str) -> List[EncryptionRecord]:
        """Get all records for a specific key."""
        pass

    @abstractmethod
    def cleanup_old_records(self, days: int = 30) -> int:
        """Clean up records older than specified days."""
        pass


class SQLiteTracker(EncryptionTrackerBackend):
    """SQLite-based encryption tracker for local storage."""

    def __init__(self, db_path: Optional[Path] = None):
        """
        Initialize SQLite tracker.

        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = db_path or DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_database()

    def _init_database(self) -> None:
        """Initialize database schema."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS encryption_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    data_hash TEXT NOT NULL,
                    ciphertext_hash TEXT UNIQUE NOT NULL,
                    key_id TEXT NOT NULL,
                    key_type TEXT NOT NULL,
                    encryption_algorithm TEXT NOT NULL,
                    is_envelope INTEGER NOT NULL,
                    encrypted_at TEXT NOT NULL,
                    data_size INTEGER NOT NULL,
                    metadata TEXT
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_data_hash
                ON encryption_records(data_hash)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_ciphertext_hash
                ON encryption_records(ciphertext_hash)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_key_id
                ON encryption_records(key_id)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_encrypted_at
                ON encryption_records(encrypted_at)
            """)
            conn.commit()

    def record_encryption(self, record: EncryptionRecord) -> None:
        """Record an encryption operation."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO encryption_records
                (data_hash, ciphertext_hash, key_id, key_type, encryption_algorithm,
                 is_envelope, encrypted_at, data_size, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.data_hash,
                    record.ciphertext_hash,
                    record.key_id,
                    record.key_type,
                    record.encryption_algorithm,
                    1 if record.is_envelope else 0,
                    record.encrypted_at.isoformat(),
                    record.data_size,
                    json.dumps(record.metadata) if record.metadata else None,
                ),
            )
            conn.commit()
        logger.debug(f"Recorded encryption: {record.ciphertext_hash[:16]}...")

    def _row_to_record(self, row: tuple) -> EncryptionRecord:
        """Convert database row to EncryptionRecord."""
        return EncryptionRecord(
            data_hash=row[1],
            ciphertext_hash=row[2],
            key_id=row[3],
            key_type=row[4],
            encryption_algorithm=row[5],
            is_envelope=bool(row[6]),
            encrypted_at=datetime.fromisoformat(row[7]),
            data_size=row[8],
            metadata=json.loads(row[9]) if row[9] else None,
        )

    def find_by_plaintext_hash(self, data_hash: str) -> Optional[EncryptionRecord]:
        """Find record by plaintext hash."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "SELECT * FROM encryption_records WHERE data_hash = ? ORDER BY encrypted_at DESC LIMIT 1",
                (data_hash,),
            )
            row = cursor.fetchone()
            if row:
                return self._row_to_record(row)
        return None

    def find_by_ciphertext_hash(self, ciphertext_hash: str) -> Optional[EncryptionRecord]:
        """Find record by ciphertext hash."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "SELECT * FROM encryption_records WHERE ciphertext_hash = ?",
                (ciphertext_hash,),
            )
            row = cursor.fetchone()
            if row:
                return self._row_to_record(row)
        return None

    def delete_record(self, ciphertext_hash: str) -> bool:
        """Delete a record by ciphertext hash."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "DELETE FROM encryption_records WHERE ciphertext_hash = ?",
                (ciphertext_hash,),
            )
            conn.commit()
            return cursor.rowcount > 0

    def get_records_by_key(self, key_id: str) -> List[EncryptionRecord]:
        """Get all records for a specific key."""
        records = []
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "SELECT * FROM encryption_records WHERE key_id = ? ORDER BY encrypted_at DESC",
                (key_id,),
            )
            for row in cursor.fetchall():
                records.append(self._row_to_record(row))
        return records

    def cleanup_old_records(self, days: int = 30) -> int:
        """Clean up records older than specified days."""
        cutoff = datetime.now().isoformat()
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "DELETE FROM encryption_records WHERE encrypted_at < datetime('now', ?)",
                (f"-{days} days",),
            )
            conn.commit()
            return cursor.rowcount


class DynamoDBTracker(EncryptionTrackerBackend):
    """DynamoDB-based encryption tracker for cloud storage."""

    def __init__(
        self,
        table_name: str = "KMSCopyPasteEncryptionRecords",
        credentials=None,
        region: str = "us-east-1",
        create_table: bool = True,
    ):
        """
        Initialize DynamoDB tracker.

        Args:
            table_name: DynamoDB table name
            credentials: AWSCredentials instance (optional, uses default chain if not provided)
            region: AWS region
            create_table: Whether to create the table if it doesn't exist
        """
        import boto3

        self.table_name = table_name

        if credentials:
            session = boto3.Session(
                aws_access_key_id=credentials.access_key_id,
                aws_secret_access_key=credentials.secret_access_key,
                aws_session_token=credentials.session_token,
                region_name=credentials.region or region,
            )
            self.dynamodb = session.resource("dynamodb")
            self.client = session.client("dynamodb")
        else:
            self.dynamodb = boto3.resource("dynamodb", region_name=region)
            self.client = boto3.client("dynamodb", region_name=region)

        if create_table:
            self._ensure_table_exists()

        self.table = self.dynamodb.Table(table_name)

    def _ensure_table_exists(self) -> None:
        """Create the DynamoDB table if it doesn't exist."""
        try:
            self.client.describe_table(TableName=self.table_name)
            logger.debug(f"DynamoDB table {self.table_name} exists")
        except self.client.exceptions.ResourceNotFoundException:
            logger.info(f"Creating DynamoDB table {self.table_name}")
            self.client.create_table(
                TableName=self.table_name,
                KeySchema=[
                    {"AttributeName": "ciphertext_hash", "KeyType": "HASH"},
                ],
                AttributeDefinitions=[
                    {"AttributeName": "ciphertext_hash", "AttributeType": "S"},
                    {"AttributeName": "data_hash", "AttributeType": "S"},
                    {"AttributeName": "key_id", "AttributeType": "S"},
                ],
                GlobalSecondaryIndexes=[
                    {
                        "IndexName": "data_hash-index",
                        "KeySchema": [
                            {"AttributeName": "data_hash", "KeyType": "HASH"},
                        ],
                        "Projection": {"ProjectionType": "ALL"},
                    },
                    {
                        "IndexName": "key_id-index",
                        "KeySchema": [
                            {"AttributeName": "key_id", "KeyType": "HASH"},
                        ],
                        "Projection": {"ProjectionType": "ALL"},
                    },
                ],
                BillingMode="PAY_PER_REQUEST",
            )
            # Wait for table to be created
            waiter = self.client.get_waiter("table_exists")
            waiter.wait(TableName=self.table_name)
            logger.info(f"DynamoDB table {self.table_name} created")

    def record_encryption(self, record: EncryptionRecord) -> None:
        """Record an encryption operation."""
        item = {
            "ciphertext_hash": record.ciphertext_hash,
            "data_hash": record.data_hash,
            "key_id": record.key_id,
            "key_type": record.key_type,
            "encryption_algorithm": record.encryption_algorithm,
            "is_envelope": record.is_envelope,
            "encrypted_at": record.encrypted_at.isoformat(),
            "data_size": record.data_size,
        }
        if record.metadata:
            item["metadata"] = record.metadata

        self.table.put_item(Item=item)
        logger.debug(f"Recorded encryption to DynamoDB: {record.ciphertext_hash[:16]}...")

    def _item_to_record(self, item: dict) -> EncryptionRecord:
        """Convert DynamoDB item to EncryptionRecord."""
        return EncryptionRecord(
            data_hash=item["data_hash"],
            ciphertext_hash=item["ciphertext_hash"],
            key_id=item["key_id"],
            key_type=item["key_type"],
            encryption_algorithm=item["encryption_algorithm"],
            is_envelope=item["is_envelope"],
            encrypted_at=datetime.fromisoformat(item["encrypted_at"]),
            data_size=int(item["data_size"]),
            metadata=item.get("metadata"),
        )

    def find_by_plaintext_hash(self, data_hash: str) -> Optional[EncryptionRecord]:
        """Find record by plaintext hash."""
        from boto3.dynamodb.conditions import Key

        response = self.table.query(
            IndexName="data_hash-index",
            KeyConditionExpression=Key("data_hash").eq(data_hash),
            Limit=1,
            ScanIndexForward=False,  # Most recent first
        )
        items = response.get("Items", [])
        if items:
            return self._item_to_record(items[0])
        return None

    def find_by_ciphertext_hash(self, ciphertext_hash: str) -> Optional[EncryptionRecord]:
        """Find record by ciphertext hash."""
        response = self.table.get_item(Key={"ciphertext_hash": ciphertext_hash})
        item = response.get("Item")
        if item:
            return self._item_to_record(item)
        return None

    def delete_record(self, ciphertext_hash: str) -> bool:
        """Delete a record by ciphertext hash."""
        try:
            self.table.delete_item(Key={"ciphertext_hash": ciphertext_hash})
            return True
        except Exception as e:
            logger.error(f"Failed to delete record: {e}")
            return False

    def get_records_by_key(self, key_id: str) -> List[EncryptionRecord]:
        """Get all records for a specific key."""
        from boto3.dynamodb.conditions import Key

        records = []
        response = self.table.query(
            IndexName="key_id-index",
            KeyConditionExpression=Key("key_id").eq(key_id),
        )
        for item in response.get("Items", []):
            records.append(self._item_to_record(item))
        return records

    def cleanup_old_records(self, days: int = 30) -> int:
        """Clean up records older than specified days."""
        from datetime import timedelta

        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        deleted = 0

        # Scan and delete old records (not efficient for large tables)
        response = self.table.scan(
            FilterExpression="encrypted_at < :cutoff",
            ExpressionAttributeValues={":cutoff": cutoff},
        )

        with self.table.batch_writer() as batch:
            for item in response.get("Items", []):
                batch.delete_item(Key={"ciphertext_hash": item["ciphertext_hash"]})
                deleted += 1

        return deleted


class EncryptionTracker:
    """
    High-level encryption tracker with support for multiple backends.

    Provides methods to check if data is already encrypted and record
    new encryption operations.
    """

    def __init__(
        self,
        backend: Optional[EncryptionTrackerBackend] = None,
        use_dynamodb: bool = False,
        dynamodb_table: str = "KMSCopyPasteEncryptionRecords",
        credentials=None,
    ):
        """
        Initialize encryption tracker.

        Args:
            backend: Pre-configured backend (optional)
            use_dynamodb: Use DynamoDB instead of SQLite
            dynamodb_table: DynamoDB table name
            credentials: AWS credentials for DynamoDB
        """
        if backend:
            self.backend = backend
        elif use_dynamodb:
            self.backend = DynamoDBTracker(
                table_name=dynamodb_table,
                credentials=credentials,
            )
        else:
            self.backend = SQLiteTracker()

    def is_already_encrypted(self, data: bytes) -> Optional[EncryptionRecord]:
        """
        Check if data is already encrypted (exists as ciphertext).

        Args:
            data: Data to check

        Returns:
            EncryptionRecord if data is already encrypted ciphertext, None otherwise
        """
        data_hash = compute_data_hash(data)
        return self.backend.find_by_ciphertext_hash(data_hash)

    def was_encrypted_before(self, data: bytes) -> Optional[EncryptionRecord]:
        """
        Check if this plaintext was encrypted before.

        Args:
            data: Plaintext data to check

        Returns:
            EncryptionRecord if this plaintext was encrypted before, None otherwise
        """
        data_hash = compute_data_hash(data)
        return self.backend.find_by_plaintext_hash(data_hash)

    def record(
        self,
        plaintext: bytes,
        ciphertext: bytes,
        key_id: str,
        key_type: str,
        encryption_algorithm: str,
        is_envelope: bool,
        metadata: Optional[dict] = None,
    ) -> EncryptionRecord:
        """
        Record an encryption operation.

        Args:
            plaintext: Original plaintext data
            ciphertext: Encrypted ciphertext
            key_id: KMS key ID or ARN
            key_type: Key type ("symmetric" or "asymmetric")
            encryption_algorithm: Algorithm used
            is_envelope: Whether envelope encryption was used
            metadata: Additional metadata

        Returns:
            The created EncryptionRecord
        """
        record = EncryptionRecord(
            data_hash=compute_data_hash(plaintext),
            ciphertext_hash=compute_data_hash(ciphertext),
            key_id=key_id,
            key_type=key_type,
            encryption_algorithm=encryption_algorithm,
            is_envelope=is_envelope,
            encrypted_at=datetime.now(),
            data_size=len(plaintext),
            metadata=metadata,
        )
        self.backend.record_encryption(record)
        return record

    def get_decryption_info(self, ciphertext: bytes) -> Optional[EncryptionRecord]:
        """
        Get information about how ciphertext was encrypted.

        Args:
            ciphertext: Encrypted data

        Returns:
            EncryptionRecord with key and algorithm info, None if not found
        """
        ciphertext_hash = compute_data_hash(ciphertext)
        return self.backend.find_by_ciphertext_hash(ciphertext_hash)

    def remove_after_decryption(self, ciphertext: bytes) -> bool:
        """
        Remove encryption record after successful decryption.

        Args:
            ciphertext: Decrypted ciphertext

        Returns:
            True if record was removed
        """
        ciphertext_hash = compute_data_hash(ciphertext)
        return self.backend.delete_record(ciphertext_hash)

    def cleanup(self, days: int = 30) -> int:
        """
        Clean up old encryption records.

        Args:
            days: Remove records older than this many days

        Returns:
            Number of records removed
        """
        return self.backend.cleanup_old_records(days)
