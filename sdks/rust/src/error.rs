//! Client error types.

use std::fmt;

use thiserror::Error;

#[derive(Error)]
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

/// Written out, not derived, to keep the MFA challenge out of `{:?}`.
impl fmt::Debug for VaultClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api { status, message } => f
                .debug_struct("Api")
                .field("status", status)
                .field("message", message)
                .finish(),
            Self::Unauthenticated => f.write_str("Unauthenticated"),
            Self::PermissionDenied(s) => f.debug_tuple("PermissionDenied").field(s).finish(),
            Self::NotFound(s) => f.debug_tuple("NotFound").field(s).finish(),
            Self::Connection(s) => f.debug_tuple("Connection").field(s).finish(),
            Self::MfaRequired {
                expires_in_seconds, ..
            } => f
                .debug_struct("MfaRequired")
                .field("challenge", &format_args!("<redacted>"))
                .field("expires_in_seconds", expires_in_seconds)
                .finish(),
            Self::InvalidPath(s) => f.debug_tuple("InvalidPath").field(s).finish(),
            Self::Config(s) => f.debug_tuple("Config").field(s).finish(),
            Self::Serialization(s) => f.debug_tuple("Serialization").field(s).finish(),
            Self::Http(e) => f.debug_tuple("Http").field(e).finish(),
        }
    }
}
