"""Configuration classes for TPM2 PKCS11 Interactions."""

from dataclasses import dataclass


@dataclass
class TPM2PKCS11Config:
    """Configuration for TPM2 operations."""

    user_pin: str
    so_pin: str
    token_label: str
    key_label: str
    pid: int = 1
    key_algorithm: str = "rsa2048"
    store_path: str = "/local/tpm2_store"
