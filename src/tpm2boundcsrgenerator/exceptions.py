"""Exceptions for the TPM2 CSR Generator."""


class TPM2Error(Exception):
    """Base exception for TPM2 operations."""

    pass


class TPM2CommandError(TPM2Error):
    """Exception raised when a TPM2 command fails."""

    pass
