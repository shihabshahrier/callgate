//! Why a secret could not be read or written. Messages name secrets, files
//! and backends, never a value.

use std::fmt;

/// A secret store operation that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretError {
    code: &'static str,
    message: String,
}

impl SecretError {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// The configured backend cannot be used (`backend_unavailable`).
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new("backend_unavailable", message)
    }

    /// A machine-readable reason:
    ///
    /// - `invalid_name`: the name does not follow the rule;
    /// - `secret_missing`: the backend has no such secret;
    /// - `value_too_short`: the value has fewer than 4 characters;
    /// - `read_only`: the backend cannot store or remove secrets;
    /// - `insecure_file`: the secrets file can be read or changed by others;
    /// - `invalid_file`: the secrets file is not `name = "value"` pairs;
    /// - `unreadable_file`: the secrets file (or the keychain's names index) cannot be read;
    /// - `invalid_entry`: the keychain refused the entry, or its stored value is not a
    ///   UTF-8 string;
    /// - `backend_unavailable`: the configured backend cannot be used.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SecretError {}
