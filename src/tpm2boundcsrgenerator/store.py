"""TPM2 store management."""

import logging
import os
from pathlib import Path

from tpm2boundcsrgenerator.config import TPM2PKCS11Config


class TPM2PKCS11StoreManager:
    """Manages the TPM2 PKCS11 store directory and environment."""

    def __init__(self, config: TPM2PKCS11Config):
        self.config = config
        self.logger = logging.getLogger(__name__).getChild("TPM2PKCS11StoreManager")

    def create_store(self) -> None:
        """Create the TPM2 PKCS11 store directory if it doesn't exist."""
        path = Path(self.config.store_path)
        if not path.exists():
            self.logger.info(f"Creating TPM2 store directory: {path}")
            path.mkdir(parents=True, exist_ok=True)
        else:
            self.logger.info(f"TPM2 store directory already exists: {path}")

    def set_environment(self) -> None:
        """Set the TPM2_PKCS11_STORE environment variable."""
        os.environ["TPM2_PKCS11_STORE"] = self.config.store_path
        self.logger.info(f"Set TPM2_PKCS11_STORE={self.config.store_path}")
