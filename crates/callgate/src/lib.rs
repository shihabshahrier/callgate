//! callgate: code mode with one gate for every MCP tool call.
//!
//! **Pre-alpha.** It contains [`config`], strict validation of a
//! `callgate.toml` (the same check `callgate check` runs), and [`serve`], the
//! MCP front end `callgate serve` runs, with passthrough mode: every
//! downstream tool through the gate and the journal. Code mode and the
//! executor arrive in later releases.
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

pub mod calling;

pub mod config;

pub mod doctor;

pub mod grants;

pub mod journal_store;
pub mod lifetime;

pub mod policy_test;

pub mod protected;
pub mod replay;

pub mod review;

pub mod runs;

pub mod serve;

pub mod tools;

#[cfg(feature = "bench")]
#[doc(hidden)]
pub mod bench;

pub use callgate_exec::release_scratch;
pub use callgate_mcp::{SERVER_STOP_GRACE, stop_all_servers};
pub use redaction::redact_panic_message;

/// How long an exit with no stop waits for the children being started to be
/// registered (#850; the ruling 8286965335). One that takes longer kills its
/// child itself, if the process still runs by then.
const SPAWNS_WITHIN: std::time::Duration = std::time::Duration::from_millis(250);

/// Kills every child callgate keeps registered, at once
/// (#385, criterion 4), for an exit that runs no destructor and no stop: a
/// panic on `main`, `serve`'s early-end deadline, or a write to a closed
/// stdout or stderr (`callgate-cli`'s `output`). These are the executor's
/// children (script workers, schema workers, type checkers), then the stdio
/// servers' process groups, whose signal macOS may need more than once, for
/// at most half a second (#673). It takes no lock, allocates nothing and
/// awaits nothing.
///
/// First no child is started any more, and those being started are waited
/// for, for at most [`SPAWNS_WITHIN`] (#850): the kill of a server lets a
/// request that waited behind its start begin another, which no kill and no
/// stop would end. Both registries are closed before either wait, because a
/// spawn can begin right after a wait on one that is still open.
pub fn kill_children() {
    // #850 (test-hooks builds only): the record of the exits with no stop
    // has where the kill begins; a test can hold the exit after it.
    #[cfg(feature = "test-hooks")]
    callgate_proto::test_exit::record("exit");
    #[cfg(unix)]
    callgate_exec::start_no_more_children();
    callgate_mcp::start_no_more_servers();
    // One bound for both: a wait has what the one before it left.
    let deadline = std::time::Instant::now() + SPAWNS_WITHIN;
    let left = || deadline.saturating_duration_since(std::time::Instant::now());
    #[cfg(unix)]
    callgate_exec::wait_for_child_spawns(left());
    callgate_mcp::wait_for_server_spawns(left());
    // The executor's registry is Unix only, as its sandbox is (#602).
    #[cfg(unix)]
    callgate_exec::kill_all_children_now();
    callgate_mcp::kill_all_servers_now();
    #[cfg(feature = "test-hooks")]
    callgate_proto::test_exit::hold_after_kill();
}

/// A line in the record of the exits with no stop (#853; test-hooks builds,
/// `callgate_proto::test_exit`). Elsewhere it does nothing.
pub fn test_exit_record(line: &str) {
    #[cfg(feature = "test-hooks")]
    callgate_proto::test_exit::record(line);
    #[cfg(not(feature = "test-hooks"))]
    let _ = line;
}

/// The test hook `CALLGATE_TEST_WRITE_RACE=<streams>` (#853; test-hooks
/// builds): the streams, `stdout` or `stderr`, comma-separated, that
/// `serve` writes to at the same moment from a thread each, once
/// `CALLGATE_TEST_PANIC_AFTER`'s file exists. Empty, at once, when the
/// variable is not set, and in other builds.
pub async fn test_write_race() -> Vec<String> {
    #[cfg(feature = "test-hooks")]
    if let Ok(streams) = std::env::var("CALLGATE_TEST_WRITE_RACE") {
        redaction::test_panic_after().await;
        return streams.split(',').map(str::to_owned).collect();
    }
    Vec::new()
}

/// A write to `stream` failed and enters its exit (#853; test-hooks
/// builds): the record has `failed <stream>`. In a write race, the first
/// entrant waits, at most 2 s, until another racing write has returned or
/// entered the exit too, so the order "one write fails and its exit is
/// under way, then another fails" is forced. Elsewhere it does nothing.
pub fn test_failed_write(stream: &str) {
    #[cfg(feature = "test-hooks")]
    {
        callgate_proto::test_exit::record(&format!("failed {stream}"));
        if std::env::var_os("CALLGATE_TEST_WRITE_RACE").is_some() {
            callgate_proto::test_exit::wait_for_lines(
                |line| line.starts_with("failed ") || line.starts_with("write returned "),
                2,
                std::time::Duration::from_secs(2),
            );
        }
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = stream;
}
// TRU-003's fuzz target `meta_tool_arguments` parses as code mode does.
#[doc(hidden)]
pub use approvals::{
    AnswerForm, AnswerGrant, AnswerRefused, AnswerScope, AnswerVerdict, KeyRingText,
    MAX_ANSWER_BYTES, MAX_ARGUMENTS_JSON_BYTES, MAX_REQUEST_BYTES, MAX_REQUEST_STATE_CHARS,
    NotItemNumbers, RequestBody, RequestState, item_numbers, terminal,
};
/// A grant's constraint as its offer line writes it (APP-004), for the
/// CLI's `grants list` and `runs show`.
#[doc(hidden)]
pub use callgate_gate::approvals::offer_constraint_text;
pub use code::MetaToolCall;

mod approvals;
mod budgets;
mod calls;
pub mod clock;
// `callgate init`'s spans of the server entries in a client's config
// (CON-002, #17), here for its fuzz targets.
#[doc(hidden)]
pub mod client_files;
mod code;
mod given_once;
mod held;
mod listing;
mod observed;
mod outputs;
mod passthrough;
mod pins;
mod plan;
pub mod prompts;
mod recorded;
mod redaction;
mod reload;
mod script;
mod sizes;
mod stack;
mod start;
mod suspend;
mod telemetry;
#[cfg(feature = "test-hooks")]
mod test_store;
mod tool_labels;
mod typecheck;

/// `callgate.lock`, the pins of the servers' tools (CON-004).
pub mod lock {
    pub use callgate_catalog::lock::{LOCK_FILE, Lock, LockError, PINNED_KEYS};
}

/// Secret stores (CRD-001): the backend `[secrets]` names, opened.
pub mod secrets {
    pub use callgate_secrets::{
        ENV_PREFIX, EnvStore, ExposeSecret, FileStore, KEYCHAIN_SERVICE, KeychainStore,
        MIN_SECRET_CHARS, SecretError, SecretName, SecretStore, SecretString, UserId, env_var_name,
        hand_over_env_secrets,
    };

    pub use crate::redaction::{hold_secret, test_panic, test_panic_serving};

    use crate::config::SecretsSettings;

    /// An opened secrets backend.
    #[derive(Debug)]
    pub enum Backend {
        /// The OS keychain.
        Keychain(KeychainStore),
        /// `CALLGATE_SECRET_*` variables of this process.
        Env(EnvStore),
        /// The secrets file.
        File(FileStore),
    }

    impl Backend {
        /// The backend as a [`SecretStore`].
        pub fn store(&self) -> &dyn SecretStore {
            match self {
                Backend::Keychain(store) => store,
                Backend::Env(store) => store,
                Backend::File(store) => store,
            }
        }

        /// The backend as a shared [`SecretStore`], for the dispatcher.
        pub fn into_shared(self) -> std::sync::Arc<dyn SecretStore> {
            match self {
                Backend::Keychain(store) => std::sync::Arc::new(store),
                Backend::Env(store) => std::sync::Arc::new(store),
                Backend::File(store) => std::sync::Arc::new(store),
            }
        }
    }

    /// Opens the backend `settings` names.
    pub fn open(settings: &SecretsSettings) -> Result<Backend, SecretError> {
        match settings.backend.as_str() {
            "keychain" => match &settings.data_dir {
                Some(dir) => KeychainStore::open(dir).map(Backend::Keychain),
                None => Err(SecretError::unavailable(
                    "the `keychain` backend keeps its names index in the user data directory, \
                     and none was found (HOME is not set)",
                )),
            },
            "env" => Ok(Backend::Env(EnvStore::from_process())),
            "file" => match &settings.file {
                Some(path) => FileStore::open(path).map(Backend::File),
                None => Err(SecretError::unavailable(
                    "the `file` backend needs `file` in [secrets]: no user config directory \
                     was found for the default",
                )),
            },
            other => Err(SecretError::unavailable(format!(
                "unknown secrets backend `{other}`; use `keychain`, `env` or `file` in [secrets]"
            ))),
        }
    }
}
