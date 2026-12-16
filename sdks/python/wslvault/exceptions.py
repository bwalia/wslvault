"""Custom exception hierarchy for the WSLVault Python SDK.

All exceptions raised by the client are subclasses of :class:`VaultError` so
callers can catch the broad base class when they do not need to distinguish
between specific failure modes.
"""

from __future__ import annotations


class VaultError(Exception):
    """Base class for all WSLVault SDK errors."""


class VaultAuthError(VaultError):
    """The request was rejected because no valid credentials were provided (HTTP 401)."""


class VaultPermissionError(VaultError):
    """The authenticated principal lacks permission for the requested operation (HTTP 403)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class VaultNotFoundError(VaultError):
    """The requested resource does not exist (HTTP 404)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class VaultConflictError(VaultError):
    """The operation conflicts with the current server state (HTTP 409), e.g. duplicate name."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class VaultApiError(VaultError):
    """A non-2xx response was returned and does not map to a more specific exception.

    Attributes:
        status_code: The HTTP status code returned by the server.
        message: The response body text.
    """

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(f"API error {status_code}: {message}")
        self.status_code = status_code
        self.message = message


class VaultConnectionError(VaultError):
    """A network-level error occurred while communicating with the vault endpoint."""


class VaultInvalidPathError(VaultError, ValueError):
    """A path or name contains a "." or ".." segment; nothing was sent."""

    def __init__(self, path: str) -> None:
        super().__init__(f"{path!r} must not contain empty, '.' or '..' segments")
        self.path = path


class VaultMfaRequiredError(VaultError):
    """The API key requires MFA: the server sent a challenge instead of a token.

    Finish the login with :meth:`WslVaultClient.login_with_mfa`, passing
    :attr:`challenge` and a code from the key's authenticator app within
    :attr:`expires_in_seconds`.

    Attributes:
        challenge: Identifies the pending login. Single-use.
        expires_in_seconds: How long the challenge stays valid.
    """

    def __init__(self, challenge: str, expires_in_seconds: int) -> None:
        super().__init__(
            "this API key requires MFA; complete the login with an authenticator "
            f"code within {expires_in_seconds} s"
        )
        self.challenge = challenge
        self.expires_in_seconds = expires_in_seconds
