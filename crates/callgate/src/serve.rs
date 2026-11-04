//! The MCP front end (EXP-001), as `callgate serve` runs it: stdio, or
//! Streamable HTTP on a loopback address, for 2026-07-28 and 2025-11-25
//! clients.
//!
//! [`Service::start`] opens what a loaded config describes. In passthrough
//! mode (EXP-003) that is the journal, the downstream servers and the gate:
//! every call is journaled, decided and only then dispatched.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use callgate_gate::Gate;
use callgate_journal::{Journal, JournalConfig, SqliteStore};
use callgate_mcp::Dispatcher;
use callgate_secrets::{ExposeSecret, SecretName, SecretStore, SecretString, env_var_name};

pub use callgate_mcp::{FrontEnd, FrontEndError, HTTP_PATH, HttpFrontEnd};

use crate::calls::{Calls, RunIds};
use crate::code::CodeMode;
use crate::config::{ExposeMode, Loaded};
use crate::outputs::Outputs;
use crate::passthrough::Passthrough;
use crate::redaction::{LoadedSecrets, Recording};
use crate::script::{ScriptLimits, Scripts};

/// The secret that holds the journal MAC key: 32 random bytes, base64
/// (data.md, "Redaction").
pub const JOURNAL_MAC_SECRET: &str = "callgate.journal-mac";

/// What `callgate serve` runs for a loaded config: the front end, and what
/// has to stop with it.
#[derive(Debug)]
pub struct Service {
    front: FrontEnd,
    parts: Option<Parts>,
}

#[derive(Debug)]
pub(crate) struct Parts {
    pub(crate) dispatcher: Arc<Dispatcher>,
    pub(crate) journal: Arc<Journal>,
}

/// Why `callgate serve` could not start, or did not stop cleanly. The
/// message is for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeError(String);

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ServeError {}

/// The secret values `serve` loads, shared with what writes its logs, so
/// every log line can be redacted (CRD-003, #103), and with the panic hook
/// (#43). Clones share one set, which grows as servers start and their
/// secrets are resolved.
#[derive(Debug, Clone)]
pub struct Redaction(Arc<LoadedSecrets>);

impl Default for Redaction {
    fn default() -> Self {
        Self(LoadedSecrets::shared())
    }
}

impl Redaction {
    /// `text` with every secret value loaded so far, in any of its encodings,
    /// replaced by `[REDACTED:<name>]`.
    pub fn redact(&self, text: &str) -> String {
        self.0.text(text)
    }
}

impl Service {
    /// Opens what `loaded` describes. Call it inside a tokio runtime.
    ///
    /// `code` mode (the meta-tools, EXP-002) and `passthrough` mode
    /// (EXP-003) open the secrets backend (when a server setting or journal
    /// redaction needs it), the journal MAC key (when redaction can apply),
    /// the journal database, the dispatcher and the gate. `hybrid` is
    /// refused (EXP-004).
    pub async fn start(loaded: Loaded) -> Result<Service, ServeError> {
        Self::start_with(loaded, Redaction::default()).await
    }

    /// [`start`](Self::start), recording every secret value it loads in
    /// `redaction`, so what logs can redact them too (#103).
    pub async fn start_with(loaded: Loaded, redaction: Redaction) -> Result<Service, ServeError> {
        let expose = loaded.expose;
        if expose == ExposeMode::Hybrid {
            return Err(ServeError(
                "`mode = \"hybrid\"` in [expose] is not available yet (EXP-004); use \
                 `passthrough` or `code`"
                    .into(),
            ));
        }
        let limits = ScriptLimits::from_config(&loaded.execute_limits, loaded.calls_per_run);
        let outputs = Outputs::from_config(loaded.output_store_mb);
        let (calls, parts) = open(loaded, redaction).await?;
        let surface: Arc<dyn callgate_mcp::Surface> = match expose {
            ExposeMode::Passthrough => Arc::new(Passthrough::new(calls)),
            _ => {
                let size = std::thread::available_parallelism().map_or(1, usize::from);
                // Pre-warmed (runtime.md, "Worker pool"): the first script
                // finds the workers ready.
                let scripts = Arc::new(
                    Scripts::new(worker_path(), size, limits, outputs)
                        .redacting(calls.shared_secrets()),
                );
                scripts.warm();
                Arc::new(CodeMode::new(calls, scripts))
            }
        };
        Ok(Service {
            front: FrontEnd::with_surface(surface),
            parts: Some(parts),
        })
    }

    /// The front end to serve. Clones share the service.
    pub fn front_end(&self) -> FrontEnd {
        self.front.clone()
    }

    /// Stops the downstream servers, then waits until the journal has
    /// stored every record, and closes it (its WAL checkpointed).
    pub async fn stop(self) -> Result<(), ServeError> {
        let Some(parts) = self.parts else {
            return Ok(());
        };
        parts.dispatcher.shutdown().await;
        parts
            .journal
            .close()
            .await
            .map_err(|error| ServeError(format!("the journal did not store every record: {error}")))
    }
}

/// The journal, the dispatcher and the gate `loaded` describes, as the
/// calls every mode makes.
pub(crate) async fn open(
    loaded: Loaded,
    seen: Redaction,
) -> Result<(Arc<Calls>, Parts), ServeError> {
    // data.md: the MAC key is needed only when redaction can apply.
    let redaction = !loaded.journal.redact.is_empty() || loaded.uses_secrets;
    let secrets_loaded = seen.0;
    let secrets = open_secrets(&loaded, &secrets_loaded, redaction).await?;

    let mut config = JournalConfig::default().redact(loaded.journal.redact.iter().cloned());
    if let Some(capacity) = loaded.journal.queue_capacity {
        config = config.queue_capacity(capacity);
    }
    if let Some(timeout) = loaded.journal.write_timeout {
        config = config.write_timeout(timeout);
    }
    if let Some(store) = &secrets {
        config = config
            .mac_key(journal_mac_key(store.as_ref()).await?)
            .secret_values(secrets_loaded.clone());
    }
    let path = loaded.journal.path.as_deref().ok_or_else(|| {
        ServeError(
            "no journal database: set `store = \"sqlite:<path>\"` in [journal] (no user data \
             directory was found for the default)"
                .into(),
        )
    })?;
    let store = open_store(path, loaded.journal.durability).await?;
    let journal = Arc::new(Journal::new(Arc::new(store), config));

    let names = loaded
        .servers
        .iter()
        .map(|server| server.name().to_owned())
        .collect();
    let dispatcher = dispatcher(loaded.servers, secrets, &secrets_loaded, loaded.listing)?;
    let gate = Gate::new(loaded.policy, journal.clone());
    let run_ids = RunIds::new().map_err(|error| {
        ServeError(format!(
            "no operating-system randomness for run ids: {error}"
        ))
    })?;
    let calls = Calls::new(
        dispatcher.clone(),
        gate,
        journal.clone(),
        names,
        run_ids,
        secrets_loaded,
    );
    Ok((
        Arc::new(calls),
        Parts {
            dispatcher,
            journal,
        },
    ))
}

/// The secrets backend `loaded` names, when `needed`, with every value it
/// hands out joining `seen`, so it is redacted from what the model gets and
/// from the journal (CRD-003). Every secret the servers refer to is loaded
/// first, so redacted before any request is answered, including those of
/// servers that start later; one that cannot be resolved is an error (fail
/// closed).
async fn open_secrets(
    loaded: &Loaded,
    seen: &Arc<LoadedSecrets>,
    needed: bool,
) -> Result<Option<Arc<dyn SecretStore>>, ServeError> {
    if !needed {
        return Ok(None);
    }
    let store = secrets_store(loaded, seen).map_err(|error| {
        ServeError(format!(
            "cannot open the `{}` secrets backend: {error}",
            loaded.secrets.backend
        ))
    })?;
    load_secrets(&loaded.servers, store.as_ref()).await?;
    #[cfg(feature = "test-hooks")]
    panic_after_secrets(seen);
    Ok(Some(store))
}

/// The test hook `CALLGATE_TEST_PANIC=after_secrets` (#43): once the
/// secrets are loaded, a panic whose message holds the first of them plain,
/// base64 (with and without padding) and URL-encoded, which the panic hook
/// must redact.
#[cfg(feature = "test-hooks")]
fn panic_after_secrets(seen: &LoadedSecrets) {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    if std::env::var_os("CALLGATE_TEST_PANIC").is_none_or(|hook| hook != "after_secrets") {
        return;
    }
    let Some(value) = seen.first_value() else {
        return;
    };
    let url: String = value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    panic!(
        "CALLGATE_TEST_PANIC after_secrets: {value} {} {} {url}",
        STANDARD.encode(&value),
        STANDARD_NO_PAD.encode(&value)
    );
}

/// The secrets backend `loaded` names, opened, with every value it hands
/// out joining `seen`; nothing is read yet.
pub(crate) fn secrets_store(
    loaded: &Loaded,
    seen: &Arc<LoadedSecrets>,
) -> Result<Arc<dyn SecretStore>, callgate_secrets::SecretError> {
    let backend = crate::secrets::open(&loaded.secrets)?;
    Ok(Arc::new(Recording::new(
        backend.into_shared(),
        seen.clone(),
    )))
}

/// The dispatcher for `servers`, resolving their `secret:` references in
/// `secrets`, with each tool listing held to `listing` (#162). A stdio
/// server's stderr is logged, redacted with `seen` (#103).
pub(crate) fn dispatcher(
    servers: Vec<callgate_mcp::ServerConfig>,
    secrets: Option<Arc<dyn SecretStore>>,
    seen: &Arc<LoadedSecrets>,
    listing: callgate_mcp::ListingLimits,
) -> Result<Arc<Dispatcher>, ServeError> {
    let mut dispatcher = Dispatcher::new(servers).map_err(|error| ServeError(error.to_string()))?;
    if let Some(store) = secrets {
        dispatcher = dispatcher.with_secrets(store);
    }
    Ok(Arc::new(
        dispatcher
            .with_stderr_redactor(seen.clone())
            .with_listing_limits(listing),
    ))
}

/// The `callgate-worker` binary scripts run in: `CALLGATE_WORKER` when it
/// is set, otherwise the one next to this executable.
pub(crate) fn worker_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CALLGATE_WORKER") {
        return PathBuf::from(path);
    }
    let name = format!("callgate-worker{}", std::env::consts::EXE_SUFFIX);
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(&name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

/// Opens the journal database at `path`. Missing directories are created,
/// readable only by this user (the journal holds call arguments).
async fn open_store(
    path: &Path,
    durability: callgate_journal::Durability,
) -> Result<SqliteStore, ServeError> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir).map_err(|error| {
            ServeError(format!(
                "cannot create the journal directory {}: {error}",
                dir.display()
            ))
        })?;
    }
    SqliteStore::open_with(path, durability)
        .await
        .map_err(|error| {
            ServeError(format!(
                "cannot open the journal at {}: {error}",
                path.display()
            ))
        })
}

/// The journal MAC key from `store`. A missing key is generated and stored
/// when the backend can write; otherwise the error says how to create it.
/// Resolves every secret `servers` refer to from `store`, once each. The
/// error names the server and the secret, never a value.
async fn load_secrets(
    servers: &[callgate_mcp::ServerConfig],
    store: &dyn SecretStore,
) -> Result<(), ServeError> {
    let mut seen = std::collections::BTreeSet::new();
    for server in servers {
        for reference in server.secret_references() {
            if !seen.insert(reference) {
                continue;
            }
            let name = SecretName::parse(reference).map_err(|error| {
                ServeError(format!(
                    "server `{}`: `secret:{reference}` is not a secret name: {error}",
                    server.name()
                ))
            })?;
            store.get(&name, None).await.map_err(|error| {
                ServeError(format!(
                    "server `{}` needs secret `{reference}`, which cannot be resolved: {error}",
                    server.name()
                ))
            })?;
        }
    }
    Ok(())
}

async fn journal_mac_key(store: &dyn SecretStore) -> Result<[u8; 32], ServeError> {
    let name = SecretName::parse(JOURNAL_MAC_SECRET)
        .map_err(|error| ServeError(format!("secret `{JOURNAL_MAC_SECRET}`: {error}")))?;
    let missing = match store.get(&name, None).await {
        Ok(value) => return decode_mac_key(value.expose_secret()),
        Err(error) if error.code() == "secret_missing" => error,
        Err(error) => {
            return Err(ServeError(format!(
                "cannot read the journal MAC key, secret `{JOURNAL_MAC_SECRET}`: {error}"
            )));
        }
    };
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|error| {
        ServeError(format!(
            "no operating-system randomness for the journal MAC key: {error}"
        ))
    })?;
    let encoded = SecretString::from(STANDARD.encode(key));
    match store.put(&name, None, encoded).await {
        Ok(()) => Ok(key),
        Err(error) if error.code() == "read_only" => Err(ServeError(format!(
            "the journal MAC key, secret `{JOURNAL_MAC_SECRET}`, is missing ({missing}), and \
             the `{}` backend cannot store it; create it: {}",
            store.backend(),
            how_to_create(store.backend(), &name)
        ))),
        Err(error) => Err(ServeError(format!(
            "cannot store a new journal MAC key as secret `{JOURNAL_MAC_SECRET}`: {error}"
        ))),
    }
}

/// How to create the MAC key for `backend` (data.md, "Redaction").
fn how_to_create(backend: &str, name: &SecretName) -> String {
    match backend {
        "env" => format!(
            "export {}=\"$(head -c 32 /dev/urandom | base64)\"",
            env_var_name(name)
        ),
        "file" => format!(
            "add `\"{JOURNAL_MAC_SECRET}\" = \"<base64>\"` to secrets.toml (mode 600), with \
             32 random bytes as base64"
        ),
        _ => {
            format!("head -c 32 /dev/urandom | base64 | callgate secrets set {JOURNAL_MAC_SECRET}")
        }
    }
}

/// `text`, base64 of exactly 32 bytes, surrounding whitespace ignored. The
/// error names the secret, never the value.
fn decode_mac_key(text: &str) -> Result<[u8; 32], ServeError> {
    let text = text.trim();
    let bytes = STANDARD
        .decode(text)
        .or_else(|_| STANDARD_NO_PAD.decode(text))
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
    bytes.ok_or_else(|| {
        ServeError(format!(
            "secret `{JOURNAL_MAC_SECRET}` is not a journal MAC key: it must be 32 bytes, base64"
        ))
    })
}

#[cfg(test)]
mod tests {
    use callgate_secrets::{EnvStore, SecretError, UserId};

    use super::*;

    /// A writable store in memory.
    #[derive(Default)]
    struct Memory(std::sync::Mutex<Option<String>>);

    #[async_trait::async_trait]
    impl SecretStore for Memory {
        async fn get(
            &self,
            name: &SecretName,
            _user: Option<&UserId>,
        ) -> Result<SecretString, SecretError> {
            let stored = self.0.lock().expect("lock").clone();
            match stored {
                Some(value) => Ok(SecretString::from(value)),
                // An empty environment store's own `secret_missing`.
                None => EnvStore::from_vars(Vec::new()).get(name, None).await,
            }
        }

        async fn put(
            &self,
            _name: &SecretName,
            _user: Option<&UserId>,
            value: SecretString,
        ) -> Result<(), SecretError> {
            *self.0.lock().expect("lock") = Some(value.expose_secret().to_owned());
            Ok(())
        }

        async fn delete(
            &self,
            _name: &SecretName,
            _user: Option<&UserId>,
        ) -> Result<(), SecretError> {
            *self.0.lock().expect("lock") = None;
            Ok(())
        }

        fn backend(&self) -> &'static str {
            "keychain"
        }
    }

    /// data.md: a missing key is generated once and then reused, so MACs
    /// stay the same across restarts.
    #[tokio::test]
    async fn jrn_001_a_missing_mac_key_is_generated_once_where_the_store_can_write() {
        let store = Memory::default();

        let first = journal_mac_key(&store).await.expect("generated");
        let again = journal_mac_key(&store).await.expect("read back");

        assert_eq!(first, again);
        let stored = store.0.lock().expect("lock").clone().expect("stored");
        assert_eq!(STANDARD.decode(stored).expect("base64"), first);
    }

    #[tokio::test]
    async fn jrn_001_a_missing_mac_key_on_a_read_only_store_says_how_to_create_it() {
        let store = EnvStore::from_vars(Vec::new());

        let error = journal_mac_key(&store).await.expect_err("cannot generate");

        assert!(
            error
                .to_string()
                .contains("export CALLGATE_SECRET_CALLGATE_JOURNAL_MAC="),
            "{error}"
        );
    }

    /// Every referenced secret is loaded, and so redacted, before `serve`
    /// answers anything; one that cannot be resolved names itself.
    #[tokio::test]
    async fn crd_003_every_referenced_secret_loads_before_serving() {
        let loaded = Arc::new(LoadedSecrets::default());
        let store = Recording::new(
            Arc::new(EnvStore::from_vars([(
                "CALLGATE_SECRET_ECHO_TOKEN".to_owned(),
                "tok-CANARY-load-7".to_owned(),
            )])),
            loaded.clone(),
        );
        let servers = [
            callgate_mcp::ServerConfig::stdio("echo", "echo").env("TOKEN", "secret:echo-token"),
            callgate_mcp::ServerConfig::stdio("again", "again").env("T", "secret:echo-token"),
        ];
        load_secrets(&servers, &store).await.expect("loaded");
        assert_eq!(
            loaded.text("used tok-CANARY-load-7"),
            "used [REDACTED:echo-token]"
        );

        let missing =
            [callgate_mcp::ServerConfig::stdio("api", "api").env("KEY", "secret:api-key")];
        let error = load_secrets(&missing, &store).await.expect_err("missing");
        let error = error.to_string();
        assert!(
            error.contains("`api`") && error.contains("`api-key`"),
            "{error}"
        );
    }

    #[test]
    fn jrn_001_a_mac_key_is_32_bytes_of_base64_and_never_shown() {
        let key = STANDARD.encode([7u8; 32]);
        assert_eq!(decode_mac_key(&format!("  {key}\n")).ok(), Some([7; 32]));
        assert_eq!(
            decode_mac_key(key.trim_end_matches('=')).ok(),
            Some([7; 32]),
            "unpadded"
        );
        let short = STANDARD.encode([7u8; 16]);
        let error = decode_mac_key(&short).expect_err("16 bytes");
        assert!(!error.to_string().contains(&short), "{error}");
        assert!(decode_mac_key("not base64!").is_err());
    }
}
