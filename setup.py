from setuptools import setup, find_packages

setup(
    name="kms-copy-paste",
    version="1.0.0",
    description="Windows context menu extension for AWS KMS encryption/decryption",
    author="KMSCopyPaste",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    python_requires=">=3.10",
    install_requires=[
        "boto3>=1.34.0",
        "aws-encryption-sdk>=3.2.0",
        "cryptography>=41.0.0",
        "pywin32>=306",
        "pyperclip>=1.8.2",
        "PyQt6>=6.6.0",
        "keyring>=24.3.0",
    ],
    entry_points={
        "console_scripts": [
            "kms-paste=kms_copy_paste.main:main",
            "kms-paste-config=kms_copy_paste.config_gui:main",
        ],
    },
)
