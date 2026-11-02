//! The `env` backend: `CALLGATE_SECRET_<NAME>` variables (development, CI,
//! containers). Read-only.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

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

/// `CALLGATE_SECRET_*` values handed over by the process that started this
/// one, instead of through the environment (#111: on macOS, `serve`
/// re-execs itself without them, because another process of the user can
/// read a process's exec-time environment).
static HANDED_OVER: OnceLock<BTreeMap<String, SecretString>> = OnceLock::new();

/// Gives the `env` backend `vars` as if they were `CALLGATE_SECRET_*`
/// variables of this process (other entries are ignored). It takes effect
/// once, before any [`EnvStore::from_process`]; a second call is refused.
pub fn hand_over_env_secrets(vars: impl IntoIterator<Item = (String, String)>) -> bool {
    let vars = vars
        .into_iter()
        .filter(|(key, _)| key.starts_with(ENV_PREFIX))
        .map(|(key, value)| (key, SecretString::from(value)))
        .collect();
    HANDED_OVER.set(vars).is_ok()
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
    /// The `CALLGATE_SECRET_*` variables of this process, and those handed
    /// over to it ([`hand_over_env_secrets`]), which win. A variable whose
    /// value is not UTF-8 is left out (its secret reads as missing).
    pub fn from_process() -> Self {
        let mut store =
            Self::from_vars(std::env::vars_os().filter_map(|(key, value)| {
                Some((key.into_string().ok()?, value.into_string().ok()?))
            }));
        if let Some(handed) = HANDED_OVER.get() {
            for (key, value) in handed {
                store.vars.insert(
                    key.clone(),
                    SecretString::from(value.expose_secret().to_owned()),
                );
            }
        }
        store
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The only test that hands secrets over: the hand-over is once per
    /// process.
    #[tokio::test]
    async fn crd_002_handed_over_secrets_read_as_env_secrets() {
        let name = SecretName::parse("handed-token").expect("name");
        assert!(EnvStore::from_process().get(&name, None).await.is_err());
        assert!(hand_over_env_secrets([
            (
                "CALLGATE_SECRET_HANDED_TOKEN".to_owned(),
                "tok-CANARY-hand-9".to_owned()
            ),
            ("NOT_A_SECRET".to_owned(), "x".to_owned()),
        ]));
        assert!(!hand_over_env_secrets([]), "a second hand-over is refused");
        let store = EnvStore::from_process();
        let value = store.get(&name, None).await.expect("handed over");
        assert_eq!(value.expose_secret(), "tok-CANARY-hand-9");
        assert!(!store.variables().any(|v| v == "NOT_A_SECRET"));
    }
}
