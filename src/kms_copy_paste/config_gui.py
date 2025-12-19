"""
Configuration GUI for KMS Copy Paste.

Provides a graphical interface for:
- Setting up AWS credentials
- Configuring KMS key settings
- Managing context menu registration
- Testing encryption/decryption
"""

import logging
import sys
from typing import Optional

logger = logging.getLogger(__name__)


def check_pyqt6():
    """Check if PyQt6 is available."""
    try:
        from PyQt6.QtWidgets import QApplication
        return True
    except ImportError:
        return False


if check_pyqt6():
    from PyQt6.QtWidgets import (
        QApplication,
        QMainWindow,
        QWidget,
        QVBoxLayout,
        QHBoxLayout,
        QFormLayout,
        QLabel,
        QLineEdit,
        QPushButton,
        QComboBox,
        QSpinBox,
        QTabWidget,
        QGroupBox,
        QMessageBox,
        QTextEdit,
        QCheckBox,
        QStatusBar,
    )
    from PyQt6.QtCore import Qt, QThread, pyqtSignal
    from PyQt6.QtGui import QFont


class ConfigWindow(QMainWindow):
    """Main configuration window."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("KMS Copy Paste - Configuration")
        self.setMinimumSize(600, 500)

        # Initialize managers
        from .credential_manager import CredentialManager, AWSCredentials, KMSConfig
        from .context_menu import ContextMenuManager

        self.credential_manager = CredentialManager()
        self.context_menu_manager = ContextMenuManager()

        self._setup_ui()
        self._load_current_config()

    def _setup_ui(self):
        """Set up the user interface."""
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        layout = QVBoxLayout(central_widget)

        # Create tab widget
        tabs = QTabWidget()
        layout.addWidget(tabs)

        # AWS Credentials tab
        tabs.addTab(self._create_credentials_tab(), "AWS Credentials")

        # KMS Configuration tab
        tabs.addTab(self._create_kms_tab(), "KMS Configuration")

        # Context Menu tab
        tabs.addTab(self._create_context_menu_tab(), "Context Menu")

        # Test tab
        tabs.addTab(self._create_test_tab(), "Test")

        # Status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)

    def _create_credentials_tab(self) -> QWidget:
        """Create the AWS credentials configuration tab."""
        widget = QWidget()
        layout = QVBoxLayout(widget)

        # Credentials group
        creds_group = QGroupBox("AWS Credentials")
        creds_layout = QFormLayout(creds_group)

        self.access_key_input = QLineEdit()
        self.access_key_input.setPlaceholderText("AKIA...")
        creds_layout.addRow("Access Key ID:", self.access_key_input)

        self.secret_key_input = QLineEdit()
        self.secret_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.secret_key_input.setPlaceholderText("Enter secret access key")
        creds_layout.addRow("Secret Access Key:", self.secret_key_input)

        self.session_token_input = QLineEdit()
        self.session_token_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.session_token_input.setPlaceholderText("Optional - for temporary credentials")
        creds_layout.addRow("Session Token:", self.session_token_input)

        self.region_combo = QComboBox()
        self.region_combo.setEditable(True)
        self.region_combo.addItems([
            "us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "eu-west-1", "eu-west-2", "eu-central-1",
            "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
        ])
        creds_layout.addRow("Region:", self.region_combo)

        layout.addWidget(creds_group)

        # Buttons
        button_layout = QHBoxLayout()

        self.save_creds_btn = QPushButton("Save Credentials")
        self.save_creds_btn.clicked.connect(self._save_credentials)
        button_layout.addWidget(self.save_creds_btn)

        self.test_creds_btn = QPushButton("Test Connection")
        self.test_creds_btn.clicked.connect(self._test_credentials)
        button_layout.addWidget(self.test_creds_btn)

        self.clear_creds_btn = QPushButton("Clear Credentials")
        self.clear_creds_btn.clicked.connect(self._clear_credentials)
        button_layout.addWidget(self.clear_creds_btn)

        layout.addLayout(button_layout)
        layout.addStretch()

        return widget

    def _create_kms_tab(self) -> QWidget:
        """Create the KMS configuration tab."""
        widget = QWidget()
        layout = QVBoxLayout(widget)

        # KMS Key group
        key_group = QGroupBox("KMS Key Configuration")
        key_layout = QFormLayout(key_group)

        self.key_id_input = QLineEdit()
        self.key_id_input.setPlaceholderText("Key ID, Alias, or ARN")
        key_layout.addRow("Key ID:", self.key_id_input)

        self.key_type_combo = QComboBox()
        self.key_type_combo.addItems(["symmetric", "asymmetric"])
        self.key_type_combo.currentTextChanged.connect(self._on_key_type_changed)
        key_layout.addRow("Key Type:", self.key_type_combo)

        self.algorithm_combo = QComboBox()
        self.algorithm_combo.addItems([
            "SYMMETRIC_DEFAULT",
            "RSAES_OAEP_SHA_256",
            "RSAES_OAEP_SHA_1",
        ])
        key_layout.addRow("Encryption Algorithm:", self.algorithm_combo)

        layout.addWidget(key_group)

        # Envelope encryption group
        envelope_group = QGroupBox("Envelope Encryption Settings")
        envelope_layout = QFormLayout(envelope_group)

        self.threshold_spin = QSpinBox()
        self.threshold_spin.setRange(1024, 1048576)  # 1KB to 1MB
        self.threshold_spin.setValue(4096)
        self.threshold_spin.setSuffix(" bytes")
        envelope_layout.addRow("Envelope Threshold:", self.threshold_spin)

        envelope_info = QLabel(
            "Data larger than this threshold will use envelope encryption "
            "(AWS Encryption SDK) instead of direct KMS encryption."
        )
        envelope_info.setWordWrap(True)
        envelope_info.setStyleSheet("color: gray; font-size: 10px;")
        envelope_layout.addRow(envelope_info)

        layout.addWidget(envelope_group)

        # Tracking group
        tracking_group = QGroupBox("Encryption Tracking")
        tracking_layout = QFormLayout(tracking_group)

        self.use_dynamodb_check = QCheckBox("Use DynamoDB for tracking")
        tracking_layout.addRow(self.use_dynamodb_check)

        self.dynamodb_table_input = QLineEdit()
        self.dynamodb_table_input.setPlaceholderText("KMSCopyPasteEncryptionRecords")
        self.dynamodb_table_input.setEnabled(False)
        self.use_dynamodb_check.toggled.connect(self.dynamodb_table_input.setEnabled)
        tracking_layout.addRow("DynamoDB Table:", self.dynamodb_table_input)

        layout.addWidget(tracking_group)

        # Buttons
        button_layout = QHBoxLayout()

        self.save_kms_btn = QPushButton("Save Configuration")
        self.save_kms_btn.clicked.connect(self._save_kms_config)
        button_layout.addWidget(self.save_kms_btn)

        self.validate_key_btn = QPushButton("Validate Key")
        self.validate_key_btn.clicked.connect(self._validate_key)
        button_layout.addWidget(self.validate_key_btn)

        layout.addLayout(button_layout)
        layout.addStretch()

        return widget

    def _create_context_menu_tab(self) -> QWidget:
        """Create the context menu configuration tab."""
        widget = QWidget()
        layout = QVBoxLayout(widget)

        # Status group
        status_group = QGroupBox("Context Menu Status")
        status_layout = QVBoxLayout(status_group)

        self.menu_status_label = QLabel("Checking...")
        self.menu_status_label.setFont(QFont("", 12))
        status_layout.addWidget(self.menu_status_label)

        layout.addWidget(status_group)

        # Actions group
        actions_group = QGroupBox("Context Menu Actions")
        actions_layout = QVBoxLayout(actions_group)

        self.register_btn = QPushButton("Register Context Menus")
        self.register_btn.clicked.connect(self._register_menus)
        actions_layout.addWidget(self.register_btn)

        self.unregister_btn = QPushButton("Unregister Context Menus")
        self.unregister_btn.clicked.connect(self._unregister_menus)
        actions_layout.addWidget(self.unregister_btn)

        layout.addWidget(actions_group)

        # Info
        info_label = QLabel(
            "Context menu entries add 'Paste Encrypted' and 'Paste Decrypted' "
            "options when you right-click in Windows Explorer or text fields.\n\n"
            "Note: Changes may require a Windows Explorer restart to take effect."
        )
        info_label.setWordWrap(True)
        layout.addWidget(info_label)

        layout.addStretch()

        # Update status
        self._update_menu_status()

        return widget

    def _create_test_tab(self) -> QWidget:
        """Create the test/demo tab."""
        widget = QWidget()
        layout = QVBoxLayout(widget)

        # Input group
        input_group = QGroupBox("Test Input")
        input_layout = QVBoxLayout(input_group)

        self.test_input = QTextEdit()
        self.test_input.setPlaceholderText("Enter text to encrypt/decrypt...")
        self.test_input.setMaximumHeight(100)
        input_layout.addWidget(self.test_input)

        layout.addWidget(input_group)

        # Buttons
        button_layout = QHBoxLayout()

        self.encrypt_btn = QPushButton("Encrypt")
        self.encrypt_btn.clicked.connect(self._test_encrypt)
        button_layout.addWidget(self.encrypt_btn)

        self.decrypt_btn = QPushButton("Decrypt")
        self.decrypt_btn.clicked.connect(self._test_decrypt)
        button_layout.addWidget(self.decrypt_btn)

        self.clear_test_btn = QPushButton("Clear")
        self.clear_test_btn.clicked.connect(self._clear_test)
        button_layout.addWidget(self.clear_test_btn)

        layout.addLayout(button_layout)

        # Output group
        output_group = QGroupBox("Test Output")
        output_layout = QVBoxLayout(output_group)

        self.test_output = QTextEdit()
        self.test_output.setReadOnly(True)
        output_layout.addWidget(self.test_output)

        layout.addWidget(output_group)

        return widget

    def _load_current_config(self):
        """Load current configuration from credential manager."""
        # Load AWS credentials
        creds = self.credential_manager.get_aws_credentials()
        if creds:
            self.access_key_input.setText(creds.access_key_id)
            self.secret_key_input.setText("********")  # Don't show actual secret
            if creds.session_token:
                self.session_token_input.setText("********")
            self.region_combo.setCurrentText(creds.region)

        # Load KMS config
        config = self.credential_manager.get_kms_config()
        if config:
            self.key_id_input.setText(config.key_id)
            self.key_type_combo.setCurrentText(config.key_type)
            self.algorithm_combo.setCurrentText(config.encryption_algorithm)
            self.threshold_spin.setValue(config.envelope_threshold_bytes)

    def _save_credentials(self):
        """Save AWS credentials to credential manager."""
        from .credential_manager import AWSCredentials

        access_key = self.access_key_input.text().strip()
        secret_key = self.secret_key_input.text().strip()
        session_token = self.session_token_input.text().strip() or None
        region = self.region_combo.currentText().strip()

        if not access_key or not secret_key:
            QMessageBox.warning(
                self,
                "Validation Error",
                "Access Key ID and Secret Access Key are required."
            )
            return

        # Don't overwrite if placeholder
        if secret_key == "********":
            QMessageBox.warning(
                self,
                "Validation Error",
                "Please enter the actual Secret Access Key."
            )
            return

        try:
            creds = AWSCredentials(
                access_key_id=access_key,
                secret_access_key=secret_key,
                region=region,
                session_token=session_token if session_token != "********" else None,
            )
            self.credential_manager.store_aws_credentials(creds)
            self.status_bar.showMessage("Credentials saved successfully", 3000)
            QMessageBox.information(self, "Success", "AWS credentials saved successfully.")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to save credentials: {e}")

    def _test_credentials(self):
        """Test AWS credentials by connecting to KMS."""
        try:
            from .kms_client import KMSClient

            creds = self.credential_manager.get_aws_credentials()
            config = self.credential_manager.get_kms_config()

            if not creds:
                QMessageBox.warning(self, "Error", "No credentials saved.")
                return

            if not config:
                QMessageBox.warning(self, "Error", "No KMS key configured.")
                return

            client = KMSClient(creds, config)
            client.validate_connection()

            QMessageBox.information(self, "Success", "Connection successful!")
            self.status_bar.showMessage("Connection test passed", 3000)

        except Exception as e:
            QMessageBox.critical(self, "Connection Failed", f"Error: {e}")

    def _clear_credentials(self):
        """Clear stored credentials."""
        reply = QMessageBox.question(
            self,
            "Confirm Clear",
            "Are you sure you want to clear stored credentials?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )

        if reply == QMessageBox.StandardButton.Yes:
            self.credential_manager.delete_aws_credentials()
            self.access_key_input.clear()
            self.secret_key_input.clear()
            self.session_token_input.clear()
            self.status_bar.showMessage("Credentials cleared", 3000)

    def _on_key_type_changed(self, key_type: str):
        """Handle key type change."""
        if key_type == "symmetric":
            self.algorithm_combo.clear()
            self.algorithm_combo.addItem("SYMMETRIC_DEFAULT")
        else:
            self.algorithm_combo.clear()
            self.algorithm_combo.addItems([
                "RSAES_OAEP_SHA_256",
                "RSAES_OAEP_SHA_1",
            ])

    def _save_kms_config(self):
        """Save KMS configuration."""
        from .credential_manager import KMSConfig

        key_id = self.key_id_input.text().strip()
        key_type = self.key_type_combo.currentText()
        algorithm = self.algorithm_combo.currentText()
        threshold = self.threshold_spin.value()

        if not key_id:
            QMessageBox.warning(self, "Validation Error", "Key ID is required.")
            return

        try:
            config = KMSConfig(
                key_id=key_id,
                key_type=key_type,
                encryption_algorithm=algorithm,
                envelope_threshold_bytes=threshold,
            )
            self.credential_manager.store_kms_config(config)
            self.status_bar.showMessage("KMS configuration saved", 3000)
            QMessageBox.information(self, "Success", "KMS configuration saved successfully.")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to save configuration: {e}")

    def _validate_key(self):
        """Validate the configured KMS key."""
        try:
            from .kms_client import KMSClient

            creds = self.credential_manager.get_aws_credentials()
            if not creds:
                QMessageBox.warning(self, "Error", "No credentials saved.")
                return

            # Create temporary config from current input
            from .credential_manager import KMSConfig

            config = KMSConfig(
                key_id=self.key_id_input.text().strip(),
                key_type=self.key_type_combo.currentText(),
                encryption_algorithm=self.algorithm_combo.currentText(),
            )

            client = KMSClient(creds, config)
            metadata = client.get_key_metadata()

            info = (
                f"Key ID: {metadata.get('KeyId', 'N/A')}\n"
                f"ARN: {metadata.get('Arn', 'N/A')}\n"
                f"Key State: {metadata.get('KeyState', 'N/A')}\n"
                f"Key Spec: {metadata.get('KeySpec', 'N/A')}\n"
                f"Key Usage: {metadata.get('KeyUsage', 'N/A')}"
            )

            QMessageBox.information(self, "Key Information", info)

        except Exception as e:
            QMessageBox.critical(self, "Validation Failed", f"Error: {e}")

    def _update_menu_status(self):
        """Update context menu status display."""
        is_registered = self.context_menu_manager.is_registered()
        if is_registered:
            self.menu_status_label.setText("Context menus are REGISTERED")
            self.menu_status_label.setStyleSheet("color: green;")
        else:
            self.menu_status_label.setText("Context menus are NOT registered")
            self.menu_status_label.setStyleSheet("color: red;")

    def _register_menus(self):
        """Register context menus."""
        if self.context_menu_manager.register_context_menus():
            self._update_menu_status()
            QMessageBox.information(
                self,
                "Success",
                "Context menus registered successfully.\n\n"
                "You may need to restart Windows Explorer for changes to take effect."
            )
        else:
            QMessageBox.critical(
                self,
                "Error",
                "Failed to register context menus.\n"
                "Try running as administrator."
            )

    def _unregister_menus(self):
        """Unregister context menus."""
        if self.context_menu_manager.unregister_context_menus():
            self._update_menu_status()
            QMessageBox.information(self, "Success", "Context menus unregistered.")
        else:
            QMessageBox.critical(self, "Error", "Failed to unregister context menus.")

    def _test_encrypt(self):
        """Test encryption with current input."""
        text = self.test_input.toPlainText()
        if not text:
            QMessageBox.warning(self, "Error", "Please enter text to encrypt.")
            return

        try:
            from .encryption_service import EncryptionService

            service = EncryptionService()
            result = service.encrypt_text(text)
            self.test_output.setPlainText(result)
            self.status_bar.showMessage("Encryption successful", 3000)

        except Exception as e:
            self.test_output.setPlainText(f"Error: {e}")

    def _test_decrypt(self):
        """Test decryption with current input."""
        text = self.test_input.toPlainText()
        if not text:
            QMessageBox.warning(self, "Error", "Please enter ciphertext to decrypt.")
            return

        try:
            from .encryption_service import EncryptionService

            service = EncryptionService()
            result = service.decrypt_text(text)
            self.test_output.setPlainText(result)
            self.status_bar.showMessage("Decryption successful", 3000)

        except Exception as e:
            self.test_output.setPlainText(f"Error: {e}")

    def _clear_test(self):
        """Clear test input and output."""
        self.test_input.clear()
        self.test_output.clear()


def main():
    """Run the configuration GUI."""
    if not check_pyqt6():
        print("PyQt6 is required for the configuration GUI.")
        print("Install it with: pip install PyQt6")
        sys.exit(1)

    app = QApplication(sys.argv)
    app.setApplicationName("KMS Copy Paste")

    window = ConfigWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
