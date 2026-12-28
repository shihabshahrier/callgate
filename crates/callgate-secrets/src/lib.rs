//! Secret stores (CRD-001; data.md, "Credentials").
//!
//! Config files name secrets (`secret:github-readonly`), never their values.
//! A [`SecretStore`] resolves a [`SecretName`] to a [`SecretString`] in the
//! host process only: values are held as `secrecy` secrets (zeroized on
//! drop), and no `Debug` or `Display` here ever prints one. A [`Redactor`]
//! replaces loaded values, and their encodings, in text and JSON.

mod env;
mod error;
mod file;
mod keychain;
mod name;
mod number;
mod redact;

pub use env::{ENV_PREFIX, EnvStore, env_var_name, hand_over_env_secrets};
pub use error::SecretError;
pub use file::FileStore;
pub use keychain::{KEYCHAIN_SERVICE, KeychainStore};
pub use name::{SecretName, UserId};
pub use number::PlainNumber;
pub use redact::{MIN_SIGNIFICANT_DIGITS, RedactingStream, Redactor, distinct_keys};
pub use secrecy::{ExposeSecret, SecretString};

use async_trait::async_trait;

/// Values shorter than this are refused when they are loaded (#34): a
/// one-, two- or three-character secret is guessable, and redaction of such a
/// short value would mangle ordinary text.
pub const MIN_SECRET_CHARS: usize = 4;

/// Where secrets live: the OS keychain, the environment, or a file.
#[async_trait]
pub trait SecretStore: Send + Sync {
    /// The value of `name`, for `user` in team mode (`None` on a laptop).
    async fn get(
        &self,
        name: &SecretName,
        user: Option<&UserId>,
    ) -> Result<SecretString, SecretError>;
    /// Stores `value` as `name`.
    async fn put(
        &self,
        name: &SecretName,
        user: Option<&UserId>,
        value: SecretString,
    ) -> Result<(), SecretError>;
    /// Removes `name`.
    async fn delete(&self, name: &SecretName, user: Option<&UserId>) -> Result<(), SecretError>;
    /// The backend's name in `[secrets] backend`: `keychain`, `env` or `file`.
    fn backend(&self) -> &'static str;
}

/// `value` as a secret, or `Err(value_too_short)` naming `name` (never the
/// value) when it has fewer than [`MIN_SECRET_CHARS`] characters.
fn checked(name: &str, backend: &str, value: String) -> Result<SecretString, SecretError> {
    if value.chars().count() < MIN_SECRET_CHARS {
        // Overwrite before dropping: the short value is a secret too.
        let secret = SecretString::from(value);
        drop(secret);
        return Err(SecretError::new(
            "value_too_short",
            format!(
                "secret `{name}` in the `{backend}` backend is shorter than {MIN_SECRET_CHARS} \
                 characters; use a longer value"
            ),
        ));
    }
    Ok(SecretString::from(value))
}
