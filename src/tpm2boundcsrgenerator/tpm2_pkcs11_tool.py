"""tpm2_ptool operations in an opinionated way"""

import logging
import re
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from tpm2boundcsrgenerator.config import TPM2PKCS11Config
from tpm2boundcsrgenerator.exceptions import TPM2CommandError


class TPM2PTool:
    """Wrapper for tpm2_ptool commands"""

    def __init__(self, config: TPM2PKCS11Config):
        self.config = config
        self.logger = logging.getLogger(__name__).getChild("TPM2PTool")

    def _run_command(
        self, cmd: List[str], error_msg: str, success_msg: Optional[str] = None
    ) -> str:
        """Run a command and return its output with custom error handling
        Args:
            cmd (List[str]): The command to run
            error_msg (str): The error message to log if the command fails
            success_msg (Optional[str]): The success message to log if the command succeeds
        Returns:
            The command stdout as string
        Raises:
            TPM2CommandError: if the command execution fails
        """
        command_str = " ".join(cmd)
        self.logger.debug(f"Running command: {' '.join(command_str)}")
        try:
            result = subprocess.run(
                cmd,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if success_msg:
                self.logger.info(success_msg)
            return result.stdout

        except subprocess.CalledProcessError as e:
            self.logger.error(
                f"Command failed with exit code {e.returncode}: {command_str}"
            )
            self.logger.error(f"Stdout: {e.stdout}")
            self.logger.error(f"Stderr: {e.stderr}")

            # Create detailed error message with command output
            detailed_error = (
                f"{error_msg}\n"
                f"Command: {command_str}\n"
                f"Exit code: {e.returncode}\n"
                f"Error output: {e.stderr}"
            )

            raise TPM2CommandError(detailed_error) from e
        except (ValueError, TypeError, AttributeError) as e:
            # Handle programming errors
            self.logger.error(f"Invalid command parameters: {command_str}: {e}")
            raise TPM2CommandError(f"Invalid command parameters: {error_msg}") from e
        except Exception as e:
            # Fallback for any unexpected exceptions
            self.logger.error(f"Unexpected error running command: {command_str}: {e}")
            raise TPM2CommandError(
                f"Unexpected error running command: {error_msg}"
            ) from e

    def initialize_tpm(self) -> None:
        """
        Initialize the TPM2 with a primary object
        Raises:
            TPM2CommandError: if the initialization fails
        """

        cmd = ["tpm2_ptool", "init"]
        error_msg = "Failed to initialize TPM with primary object"
        success_msg = "Successfully initialized TPM with primary object"

        self._run_command(cmd, error_msg, success_msg)

    def add_token(self) -> None:
        """Create the PKCS11 token.

        Raises:
            TPM2CommandError: If token creation fails
        """
        cmd = [
            "tpm2_ptool",
            "addtoken",
            f"--pid={str(self.config.pid)}",
            f"--userpin={self.config.user_pin}",
            f"--sopin={self.config.so_pin}",
            f"--label={self.config.token_label}",
        ]

        error_msg = (
            f"Failed to create PKCS11 token with label '{self.config.token_label}'"
        )
        success_msg = (
            f"Successfully created PKCS11 token with label '{self.config.token_label}'"
        )

        self._run_command(cmd, error_msg, success_msg)

    def add_key(self) -> None:
        """Create the key object.

        Raises:
            TPM2CommandError: If key creation fails
        """
        cmd = [
            "tpm2_ptool",
            "addkey",
            f"--algorithm={self.config.key_algorithm}",
            f"--label={self.config.token_label}",
            f"--userpin={self.config.user_pin}",
            f"--key-label={self.config.key_label}",
        ]

        error_msg = (
            f"Failed to create key object '{self.config.key_label}' "
            f"with algorithm '{self.config.key_algorithm}'"
        )
        success_msg = (
            f"Successfully created key object with label '{self.config.key_label}'"
        )

        self._run_command(cmd, error_msg, success_msg)

    def add_certificate(self, cert_path: str) -> None:
        """
        Add a certificate to the TPM2 token.

        Args:
            cert_path (str): Path to the certificate file to be added

        Raises:
            TPM2CommandError: If certificate addition fails
        """
        cmd = [
            "tpm2_ptool",
            "addcert",
            f"--label={self.config.token_label}",
            f"--key-label={self.config.key_label}",
            cert_path,
        ]

        error_msg = (
            f"Failed to add certificate from '{cert_path}' "
            f"to token '{self.config.token_label}' with key '{self.config.key_label}'"
        )
        success_msg = (
            f"Successfully added certificate from '{cert_path}' "
            f"to token '{self.config.token_label}'"
        )

        self._run_command(cmd, error_msg, success_msg)

    def export_key(self) -> Tuple[str, str]:
        """
        Export the TPM2-TSS private object to /run/'{key_label}.pem' from the token

        Returns:
            Tuple[str, str]: Tuple containing (object_auth, key_content)
        Raises:
            TPM2CommandError: If key export fails or object-auth extraction fails
        """

        cmd = [
            "tpm2_ptool",
            "export",
            f"--label={self.config.token_label}",
            f"--key-label={self.config.key_label}",
            f"--userpin={self.config.user_pin}",
            f"--output-prefix=/run/{self.config.key_label}",
        ]

        error_msg = f"Failed to export key with label '{self.config.key_label}'"

        try:
            output = self._run_command(
                cmd,
                error_msg,
                f"Successfully exported key with label '{self.config.key_label}'",
            )

            # Extract the object-auth
            auth_match = re.search(r"object-auth:\s+(\S+)", output)

            if not auth_match:
                extract_error = (
                    f"Failed to extract object-auth from export output for key "
                    f"'{self.config.key_label}'. Output format may have changed."
                )
                self.logger.error(extract_error)
                self.logger.error(f"Export output: {output}")
                raise TPM2CommandError(extract_error)

            object_auth = auth_match.group(1)

            # Verify key file exists with specific error handling
            key_path = Path(f"/run/{self.config.key_label}.pem")

            # Verify key file exists with specific error handling
            if not key_path.exists():
                file_error = (
                    f"Key file '{key_path}' not found after export. "
                    f"Export command may have succeeded but file was not created."
                )
                self.logger.error(file_error)
                raise TPM2CommandError(file_error)
            try:
                with open(key_path, "r") as f:
                    key_content = f.read()

                if not key_content:
                    content_error = f"Key file '{key_path}' is empty after export."
                    self.logger.error(content_error)
                    raise TPM2CommandError(content_error)

                return object_auth, key_content

            except (IOError, OSError) as e:
                read_error = f"Failed to read key file '{key_path}': {str(e)}"
                self.logger.error(read_error)
                raise TPM2CommandError(read_error) from e
            except (UnicodeDecodeError, AttributeError) as e:
                # Handle encoding or attribute errors
                read_error = f"Failed to decode key file '{key_path}': {str(e)}"
                self.logger.error(read_error)
                raise TPM2CommandError(read_error) from e
            except Exception as e:
                # Fallback for any unexpected exceptions
                read_error = f"Unexpected error reading key file '{key_path}': {str(e)}"
                self.logger.error(read_error)
                raise TPM2CommandError(read_error) from e
        except TPM2CommandError:
            raise
        except (ValueError, KeyError, AttributeError) as e:
            # Handle data structure or attribute errors
            self.logger.error(f"Key export failed with invalid data: {e}")
            raise TPM2CommandError(f"Export operation failed: {e}") from e
        except Exception as e:
            # Fallback for any unexpected exceptions during export
            self.logger.error(f"Unexpected error during key export: {e}")
            raise TPM2CommandError("Unexpected error during key export") from e
