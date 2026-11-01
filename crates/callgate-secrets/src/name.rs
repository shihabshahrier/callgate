//! Secret names and user ids.

use std::fmt;

use crate::SecretError;

/// The longest secret name.
const MAX_NAME_CHARS: usize = 64;

/// A secret's name: `^[a-z0-9][a-z0-9_.-]{0,63}$`, for example
/// `github-readonly` or `callgate.journal-mac`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecretName(String);

impl SecretName {
    /// `text`, if it follows the rule.
    pub fn parse(text: &str) -> Result<Self, SecretError> {
        let mut chars = text.chars();
        let first_ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        let rest_ok = chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'));
        if first_ok && rest_ok && text.len() <= MAX_NAME_CHARS {
            Ok(Self(text.to_owned()))
        } else {
            Err(SecretError::new(
                "invalid_name",
                format!(
                    "invalid secret name {text:?}: a name is 1 to {MAX_NAME_CHARS} characters of \
                     `a-z0-9_.-`, starting with `a-z0-9` (`^[a-z0-9][a-z0-9_.-]{{0,63}}$`)"
                ),
            ))
        }
    }

    /// The name as written.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A user, in team mode: whose copy of a per-user secret to use.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserId(String);

impl UserId {
    /// The user with this id.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The id as given.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
