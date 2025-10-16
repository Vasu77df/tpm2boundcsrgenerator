"""Main workflow for TPM2 CSR generation."""

import logging
import subprocess
from typing import Dict

from tpm2boundcsrgenerator.config import TPM2PKCS11Config
from tpm2boundcsrgenerator.exceptions import TPM2Error
from tpm2boundcsrgenerator.csr import CSRGenerator
from tpm2boundcsrgenerator.store import TPM2PKCS11StoreManager
from tpm2boundcsrgenerator.tpm2_pkcs11_tool import TPM2PTool


class TPM2CSRWorkflow:
    """Main workflow class for generating a CSR using TPM2."""

    def __init__(self, config: TPM2PKCS11Config):
        self.config = config
        self.store_manager = TPM2PKCS11StoreManager(config)
        self.tpm_tool = TPM2PTool(config)
        self.csr_generator = CSRGenerator(config)
        self.logger = logging.getLogger(__name__).getChild("TPM2CSRGenerationWorkflow")

    def run(self, subject_info: Dict[str, str]) -> str:
        """Run the complete workflow.

        Args:
            subject_info: Dictionary containing subject information for the CSR
                (e.g., {"CN": "example.com", "O": "Example Inc", ...})

        Returns:
            Path to the generated CSR file

        Raises:
            TPM2Error: If TPM2 workflow execution fails or unexpected errors occur
            OSError: If file operations fail
            IOError: If I/O operations fail
            subprocess.CalledProcessError: If TPM2 commands fail
        """
        try:
            # Step 1: Create and set up the TPM2 store
            self.logger.info("Starting TPM2 CSR generation workflow")
            self.store_manager.create_store()
            self.store_manager.set_environment()

            # Step 2: Initialize the TPM
            self.tpm_tool.initialize_tpm()

            # Step 3: Create PKCS11 token
            self.tpm_tool.add_token()

            # Step 4: Create key object
            self.tpm_tool.add_key()

            # Step 5: Export the TPM2-TSS object
            key_auth, key_content = self.tpm_tool.export_key()
            # Default loaction for export TPM2-TSS key
            key_path = f"/run/{self.config.key_label}.pem"

            # Step 6: Generate CSR
            csr_path = self.csr_generator.generate_tpm2_bound_csr(
                key_path, key_auth, subject_info
            )

            self.logger.info(f"CSR generation completed successfully: {csr_path}")
            return csr_path

        except (
            OSError,
            IOError,
            subprocess.CalledProcessError,
            RuntimeError,
            ValueError,
        ) as e:
            self.logger.error(f"Error during CSR generation: {str(e)}")
            raise
        except (TypeError, AttributeError, KeyError) as e:
            self.logger.error(f"TPM2 workflow failed with unexpected error: {str(e)}")
            raise TPM2Error(
                f"TPM2 workflow execution failed: {e}",
            )
        except Exception as e:
            # Fallback for any unexpected exceptions
            self.logger.error(f"Unexpected error during CSR generation: {str(e)}")
            raise TPM2Error(
                f"Unexpected error in TPM2 CSR workflow: {e}",
            )
