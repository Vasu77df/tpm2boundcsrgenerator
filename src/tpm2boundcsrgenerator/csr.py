"""Certificate Signing Request generation."""

import logging
import os
import platform
import subprocess
import tempfile
from typing import Dict, List

from tpm2boundcsrgenerator.config import TPM2PKCS11Config
from tpm2boundcsrgenerator.exceptions import TPM2CommandError


class CSRGenerator:
    """Generates a Certificate Signing Request using the TPM2 provider."""

    def __init__(self, config: TPM2PKCS11Config):
        self.config = config
        self.logger = logging.getLogger(__name__).getChild("CSR")

    def generate_tpm2_bound_csr(
        self, key_path: str, key_auth: str, subject_info: Dict[str, str]
    ) -> str:
        """Generate a CSR with the TPM2 provider.

        Args:
            key_path: Path to the TSS private key file
            key_auth: Authentication string for the private key
            subject_info: Dictionary containing subject information for the CSR

        Returns:
            Path to the generated CSR file
        """
        hostname = platform.node()
        csr_path = f"/run/{hostname}.csr"

        # Create a temporary subject configuration file
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as subject_file:
            subject_file.write("[req]\n")
            subject_file.write("distinguished_name=req_dn\n")
            subject_file.write("prompt=no\n")
            subject_file.write("[req_dn]\n")

            for key, value in subject_info.items():
                subject_file.write(f"{key}={value}\n")

            subject_file_path = subject_file.name

        try:
            self.logger.info(f"Generating CSR to: {csr_path}")
            cmd = [
                "openssl",
                "req",
                "-new",
                "-provider",
                "tpm2",
                "-provider",
                "base",
                "-key",
                key_path,
                "-passin",
                f"pass:{key_auth}",
                "-out",
                csr_path,
                "-config",
                subject_file_path,
            ]

            self._run_command(cmd)
            return csr_path
        finally:
            # Clean up the temporary file
            os.unlink(subject_file_path)

    def _run_command(self, cmd: List[str]) -> str:
        """Run a command and return its output."""
        self.logger.debug(f"Running command: {' '.join(cmd)}")
        try:
            result = subprocess.run(
                cmd,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            return result.stdout
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Command failed with exit code {e.returncode}")
            self.logger.error(f"Stdout: {e.stdout}")
            self.logger.error(f"Stderr: {e.stderr}")
            raise TPM2CommandError(f"Command failed: {' '.join(cmd)}") from e
        except (ValueError, TypeError, AttributeError) as e:
            self.logger.error(
                f"CSR generation failed with unexpected error: {' '.join(cmd)}: {e}"
            )
            raise TPM2CommandError(f"CSR generation failed: {e}") from e
        except Exception as e:
            # Fallback for any unexpected exceptions
            self.logger.error(f"Unexpected error running command: {' '.join(cmd)}: {e}")
            raise TPM2CommandError(
                f"Unexpected error running command: {' '.join(cmd)}"
            ) from e
