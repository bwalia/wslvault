//! Client error types.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultClientError {
    #[error("vault API error ({status}): {message}")]
    Api { status: u16, message: String },

    #[error("authentication required")]
    Unauthenticated,

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("secret not found: {0}")]
    NotFound(String),

    #[error("connection error: {0}")]
    Connection(String),

    /// The API key requires MFA: the server sent a challenge instead of a
    /// token. Pass `challenge` and a code from the key's authenticator app to
    /// `VaultClient::authenticate_mfa` within `expires_in_seconds`.
    #[error(
        "this API key requires MFA; complete the login with an authenticator code \
         within {expires_in_seconds} s"
    )]
    MfaRequired {
        /// Identifies the pending login. Single-use.
        challenge: String,
        /// How long the challenge stays valid.
        expires_in_seconds: u64,
    },

    /// A path or name the client refused to put in a URL (a `.` or `..`
    /// segment, or an empty name).
    #[error("invalid path: {0}")]
    InvalidPath(String),

    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error(transparent)]
    Http(#[from] reqwest::Error),
}
