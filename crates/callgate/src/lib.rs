//! callgate: code mode with one gate for every MCP tool call.
//!
//! **Pre-alpha.** It contains [`config`], strict validation of a
//! `callgate.toml` (the same check `callgate check` runs), and [`serve`], the
//! MCP front end `callgate serve` runs. The gate, executor and journal arrive
//! in later releases.
//!
//! ```
//! use std::path::Path;
//!
//! let config = b"version = 1\n\n[server.github]\ncommand = \"github-mcp-server\"\n";
//! let summary = callgate::config::check(Path::new("callgate.toml"), config).unwrap();
//! assert_eq!(summary.servers, 1);
//!
//! let typo = b"version = 1\n\n[server.github]\ncomand = \"github-mcp-server\"\n";
//! let problems = callgate::config::check(Path::new("callgate.toml"), typo).unwrap_err();
//! assert!(problems.iter().any(|p| p.hint.as_deref().unwrap_or("").contains("command")));
//! ```
#![warn(missing_docs)]

pub mod config;

/// The MCP front end (EXP-001), as `callgate serve` runs it: stdio, or
/// Streamable HTTP on a loopback address, for 2026-07-28 and 2025-11-25
/// clients.
pub mod serve {
    pub use callgate_mcp::{FrontEnd, FrontEndError, HTTP_PATH, HttpFrontEnd};
}

/// Secret stores (CRD-001): the backend `[secrets]` names, opened.
pub mod secrets {
    pub use callgate_secrets::{
        ENV_PREFIX, EnvStore, ExposeSecret, FileStore, MIN_SECRET_CHARS, SecretError, SecretName,
        SecretStore, SecretString, UserId, env_var_name,
    };

    use crate::config::SecretsSettings;

    /// An opened secrets backend.
    #[derive(Debug)]
    pub enum Backend {
        /// `CALLGATE_SECRET_*` variables of this process.
        Env(EnvStore),
        /// The secrets file.
        File(FileStore),
    }

    /// Opens the backend `settings` names. The `keychain` backend arrives with
    /// CRD-001's second part (#32).
    pub fn open(settings: &SecretsSettings) -> Result<Backend, SecretError> {
        match settings.backend.as_str() {
            "env" => Ok(Backend::Env(EnvStore::from_process())),
            "file" => match &settings.file {
                Some(path) => FileStore::open(path).map(Backend::File),
                None => Err(SecretError::unavailable(
                    "the `file` backend needs `file` in [secrets]: no user config directory \
                     was found for the default",
                )),
            },
            other => Err(SecretError::unavailable(format!(
                "the `{other}` secrets backend is not available in this build yet; use \
                 `backend = \"env\"` or `backend = \"file\"` in [secrets]"
            ))),
        }
    }
}
