//! The `env` backend: `CALLGATE_SECRET_<NAME>` variables (development, CI,
//! containers). Read-only.

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};

use crate::{SecretError, SecretName, SecretStore, UserId, checked};

/// The prefix of every variable the `env` backend reads.
pub const ENV_PREFIX: &str = "CALLGATE_SECRET_";

/// The variable that holds `name`: [`ENV_PREFIX`], then the name in upper
/// case with `-` and `.` as `_` (`github-readonly` is
/// `CALLGATE_SECRET_GITHUB_READONLY`).
pub fn env_var_name(name: &SecretName) -> String {
    let suffix: String = name
        .as_str()
        .chars()
        .map(|c| match c {
            '-' | '.' => '_',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    format!("{ENV_PREFIX}{suffix}")
}

/// Secrets from environment variables, read once when the store is made.
pub struct EnvStore {
    /// Variable name to value, prefixed variables only.
    vars: BTreeMap<String, SecretString>,
}

impl fmt::Debug for EnvStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvStore")
            .field("variables", &self.vars.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl EnvStore {
    /// The `CALLGATE_SECRET_*` variables of this process. A variable whose
    /// value is not UTF-8 is left out (its secret reads as missing).
    pub fn from_process() -> Self {
        Self::from_vars(
            std::env::vars_os().filter_map(|(key, value)| {
                Some((key.into_string().ok()?, value.into_string().ok()?))
            }),
        )
    }

    /// The `CALLGATE_SECRET_*` entries of `vars` (other entries are ignored).
    pub fn from_vars(vars: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            vars: vars
                .into_iter()
                .filter(|(key, _)| key.starts_with(ENV_PREFIX))
                .map(|(key, value)| (key, SecretString::from(value)))
                .collect(),
        }
    }

    /// The names of the variables the store holds, for `callgate secrets
    /// list` (several secret names can map to one variable, so variables are
    /// listed, not names).
    pub fn variables(&self) -> impl Iterator<Item = &str> {
        self.vars.keys().map(String::as_str)
    }
}

#[async_trait]
impl SecretStore for EnvStore {
    async fn get(
        &self,
        name: &SecretName,
        _user: Option<&UserId>,
    ) -> Result<SecretString, SecretError> {
        let variable = env_var_name(name);
        let Some(value) = self.vars.get(&variable) else {
            return Err(SecretError::new(
                "secret_missing",
                format!(
                    "secret `{name}` is not in the `env` backend: set the environment \
                     variable {variable}"
                ),
            ));
        };
        checked(name.as_str(), "env", value.expose_secret().to_owned())
    }

    async fn put(
        &self,
        name: &SecretName,
        _user: Option<&UserId>,
        _value: SecretString,
    ) -> Result<(), SecretError> {
        Err(read_only(name))
    }

    async fn delete(&self, name: &SecretName, _user: Option<&UserId>) -> Result<(), SecretError> {
        Err(read_only(name))
    }

    fn backend(&self) -> &'static str {
        "env"
    }
}

fn read_only(name: &SecretName) -> SecretError {
    SecretError::new(
        "read_only",
        format!(
            "the `env` backend is read-only: set or unset {} in callgate's environment instead",
            env_var_name(name)
        ),
    )
}
