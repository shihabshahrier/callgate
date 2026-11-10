//! The tools `serve` offers, for `callgate tools list`, `search` and `show`
//! (DX-001, #40).
//!
//! [`Tools::open`] starts the configured servers as `serve` starts them:
//! every secret they refer to is loaded first, so it is redacted from all
//! that is shown (CRD-003). Their tools are listed and checked as `serve`
//! lists them, searched with the catalog `search_tools` uses (DIS-001), and
//! shown with the stub `get_tool` gives (TYP-001). Each listing is checked
//! against `callgate.lock` as `serve` checks it (CON-004): a quarantined
//! tool is not shown, and what an operator would accept is recorded in the
//! store for `callgate tools diff`. No journal entry is written and no tool
//! is called.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use callgate_catalog::lock::{Lock, definition};
use callgate_catalog::{MAX_RESULTS, python_tool_stub_pinned};
use callgate_journal::PendingTools;
use callgate_mcp::Dispatcher;
use callgate_policy::labels::{ConditionalLabels, Hints, Labels};
use callgate_secrets::{SecretError, SecretName, SecretStore, SecretString, UserId};
use rmcp::model::Tool;
use serde_json::Value;

use crate::config::Loaded;
use crate::listing::{Listings, Lookup};
use crate::pins::Pins;
use crate::redaction::LoadedSecrets;
use crate::serve;

/// How many results [`Tools::search`] gives when no limit is asked for, as
/// the `search_tools` meta-tool.
pub const DEFAULT_SEARCH_LIMIT: usize = 10;

/// The most results [`Tools::search`] gives, whatever limit is asked for.
pub const MAX_SEARCH_LIMIT: usize = MAX_RESULTS;

/// The longest query [`Tools::search`] takes, in characters, as the
/// `search_tools` meta-tool.
pub const MAX_QUERY_CHARS: usize = 500;

/// How every tool can be called: directly and from scripts. Per-tool
/// calling modes (direct-only, code-only) arrive with EXP-004 (Phase 2).
pub const CALLING_MODE: &str = "both";

/// Whether the gate uses tools' labels in its decisions. Not until GAT-003
/// wires the resolver in (Phase 2): until then, conditions that read labels
/// evaluate fail-closed, and the labels shown are what they will be.
pub const LABELS_IN_EFFECT: bool = false;

/// How long [`first_lock`] gives each server to start and list its tools.
pub const FIRST_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The first `callgate.lock` (CON-004, ruling 1 on #224): what `callgate
/// init` writes.
#[derive(Debug, Default)]
pub struct FirstLock {
    /// Every tool the servers list now, pinned.
    pub lock: Lock,
    /// Each server that could not list its tools, with why (redacted).
    pub failed: Vec<(String, String)>,
    /// Each tool left unpinned because its definition holds a loaded
    /// secret's value, which the lock must not keep (`server.tool`).
    pub held: Vec<String>,
}

/// Lists every server of `loaded` once, each within
/// [`FIRST_LOCK_TIMEOUT`], and pins each tool as listed: the lock `init`
/// writes, so the tools reviewed at setup are the ones offered. A server
/// that fails is left out, and its tools stay quarantined until accepted.
/// Call it inside a tokio runtime.
pub async fn first_lock(loaded: Loaded) -> FirstLock {
    let secrets = LoadedSecrets::shared();
    let store = if loaded.uses_secrets {
        serve::secrets_store(&loaded, &secrets).ok()
    } else {
        None
    };
    let servers: Vec<callgate_mcp::ServerConfig> = loaded
        .servers
        .into_iter()
        .map(|server| server.timeout(FIRST_LOCK_TIMEOUT))
        .collect();
    let names: Vec<String> = servers.iter().map(|s| s.name().to_owned()).collect();
    let mut first = FirstLock::default();
    let dispatcher = match serve::dispatcher(servers, store, &secrets, loaded.listing) {
        Ok(dispatcher) => dispatcher,
        Err(error) => {
            first.failed = names
                .into_iter()
                .map(|name| (name, error.to_string()))
                .collect();
            return first;
        }
    };
    for name in names {
        match dispatcher.list_tools(&name).await {
            Ok(tools) => {
                for tool in crate::listing::usable(&name, tools) {
                    let listed = definition(&tool);
                    let shown = secrets
                        .tools(vec![tool.clone()])
                        .pop()
                        .map(|t| definition(&t));
                    let key = format!("{name}.{}", tool.name);
                    if shown.as_ref() == Some(&listed) {
                        first.lock.insert(key, listed);
                    } else {
                        first.held.push(secrets.text(&key));
                    }
                }
            }
            Err(error) => first.failed.push((name, secrets.text(&error.to_string()))),
        }
    }
    dispatcher.shutdown().await;
    first
}

/// The configured servers, started, and the tools they offer.
pub struct Tools {
    listings: Listings,
    dispatcher: Arc<Dispatcher>,
    secrets: Arc<LoadedSecrets>,
    labels: Labels,
    trusted: BTreeSet<String>,
}

impl fmt::Debug for Tools {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tools")
            .field("servers", &self.listings.servers())
            .finish_non_exhaustive()
    }
}

/// Why [`Tools::open`] could not start: the servers could not be set up
/// from the config. Secrets are not read there: each server reads its own
/// when it starts, and fails alone when one cannot be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenError(String);

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OpenError {}

/// A secrets backend that could not be opened: every read fails with why,
/// so only the servers that need a secret fail.
struct Unopened {
    backend: &'static str,
    error: SecretError,
}

#[async_trait::async_trait]
impl SecretStore for Unopened {
    async fn get(
        &self,
        _name: &SecretName,
        _user: Option<&UserId>,
    ) -> Result<SecretString, SecretError> {
        Err(self.error.clone())
    }

    async fn put(
        &self,
        _name: &SecretName,
        _user: Option<&UserId>,
        _value: SecretString,
    ) -> Result<(), SecretError> {
        Err(self.error.clone())
    }

    async fn delete(&self, _name: &SecretName, _user: Option<&UserId>) -> Result<(), SecretError> {
        Err(self.error.clone())
    }

    fn backend(&self) -> &'static str {
        self.backend
    }
}

/// `[secrets] backend`, as a store names itself.
fn backend_name(backend: &str) -> &'static str {
    match backend {
        "keychain" => "keychain",
        "env" => "env",
        "file" => "file",
        _ => "unknown",
    }
}

/// One server's listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerListing {
    /// The server's name.
    pub name: String,
    /// How many usable tools it lists, or why they could not be listed.
    pub tools: Result<usize, ListingError>,
}

/// Why a server's tools could not be listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingError {
    /// The dispatcher's code: `listing_too_large` when the listing went over
    /// a limit in `[limits]` or the bound on one message (#162).
    pub code: &'static str,
    /// What went wrong, the code and the server first (redacted).
    pub message: String,
}

impl fmt::Display for ListingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// One tool, as the model would see it: redacted.
#[derive(Debug, Clone)]
pub struct Listed {
    /// `server.tool`.
    pub name: String,
    /// The server.
    pub server: String,
    /// The tool's description, as the server gave it (redacted); empty
    /// without one. Untrusted text.
    pub description: String,
    /// The labels every call of it has, sorted (gate.md, "Where labels
    /// come from").
    pub labels: Vec<String>,
    /// The labels `[[label]]` entries with `when` add to the calls that
    /// make their condition true.
    pub conditional_labels: Vec<ConditionalLabels>,
}

impl Tools {
    /// `server`'s `tool`, listed with its labels.
    fn listed(&self, server: &str, tool: &Tool) -> Listed {
        let name = format!("{server}.{}", tool.name);
        let hints = tool.annotations.as_ref().map(|hints| Hints {
            read_only: hints.read_only_hint,
            destructive: hints.destructive_hint,
            open_world: hints.open_world_hint,
        });
        let resolved = self
            .labels
            .resolve(&name, self.trusted.contains(server), hints);
        Listed {
            server: server.to_owned(),
            description: tool.description.as_deref().unwrap_or_default().to_owned(),
            labels: resolved.labels().iter().cloned().collect(),
            conditional_labels: resolved.conditional(),
            name,
        }
    }
}

/// One tool in full, for `tools show`.
#[derive(Debug, Clone)]
pub struct Shown {
    /// The tool, as listed.
    pub listed: Listed,
    /// Its Python stub, as `get_tool` gives it.
    pub stub: String,
    /// Its input schema, as the server gave it (redacted).
    pub input_schema: Value,
    /// Its output schema, as the server gave it (redacted), when it gave one.
    pub output_schema: Option<Value>,
}

/// Why [`Tools::show`] found no tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShowError {
    /// No server callgate knows lists the tool; the message says which part
    /// of the name is wrong.
    NoSuchTool(String),
    /// The tool's server could not list its tools (redacted).
    Unavailable(String),
    /// The tool's server's listing went over a limit in `[limits]` or the
    /// bound on one message (#162), so its tools are not offered
    /// (redacted).
    TooLarge(String),
    /// The tool is quarantined (CON-004): the message says what changed,
    /// never the values.
    Quarantined(String),
}

impl fmt::Display for ShowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchTool(message)
            | Self::Unavailable(message)
            | Self::TooLarge(message)
            | Self::Quarantined(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ShowError {}

impl Tools {
    /// Prepares `loaded`'s servers. Each starts when first listed, and only
    /// then reads the secrets it refers to (#153 review): a command reads
    /// only the secrets of the servers it starts, and a server whose secret
    /// cannot be resolved (or whose backend cannot be opened) fails alone.
    /// Every value read joins what is redacted from all that is shown.
    /// Call it inside a tokio runtime.
    pub async fn open(loaded: Loaded) -> Result<Tools, OpenError> {
        let secrets = LoadedSecrets::shared();
        let store = loaded.uses_secrets.then(|| {
            serve::secrets_store(&loaded, &secrets).unwrap_or_else(|error| {
                Arc::new(Unopened {
                    backend: backend_name(&loaded.secrets.backend),
                    error,
                })
            })
        });
        let names: Vec<String> = loaded
            .servers
            .iter()
            .map(|server| server.name().to_owned())
            .collect();
        let pending = match &loaded.journal.path {
            Some(path) => {
                serve::journal_dir(path).map_err(OpenError)?;
                PendingTools::open(path).await.map_err(|error| {
                    OpenError(format!(
                        "cannot open the journal at {}: {error}",
                        path.display()
                    ))
                })?
            }
            // No store to record in: `callgate tools diff` will have
            // nothing to show.
            None => PendingTools::memory(),
        };
        let pins = Arc::new(
            Pins::load(
                loaded.lock_path.clone(),
                loaded.lock_bound(),
                Arc::new(pending),
            )
            .map_err(OpenError)?,
        );
        let dispatcher = serve::dispatcher(loaded.servers, store, &secrets, loaded.listing)
            .map_err(|error| OpenError(error.to_string()))?;
        Ok(Tools {
            listings: Listings::new(dispatcher.clone(), names, secrets.clone(), pins),
            dispatcher,
            secrets,
            labels: loaded.labels,
            trusted: loaded.trusted_servers,
        })
    }

    /// Every server's listing, in config order, and every tool listed,
    /// sorted by name. All servers are listed at once.
    pub async fn list(&self) -> (Vec<ServerListing>, Vec<Listed>) {
        let mut servers = Vec::new();
        let mut tools = Vec::new();
        let listed = self.listings.list_all().await;
        // Every server started has read its secrets by now.
        self.secrets.test_panic_after_loading();
        for (server, listed) in listed {
            match listed {
                Ok(listed) => {
                    let shown = self.secrets.tools(listed);
                    servers.push(ServerListing {
                        name: server.clone(),
                        tools: Ok(shown.len()),
                    });
                    tools.extend(shown.iter().map(|tool| self.listed(&server, tool)));
                }
                Err(error) => servers.push(ServerListing {
                    name: server,
                    tools: Err(ListingError {
                        code: error.code(),
                        message: self.secrets.text(&error.to_string()),
                    }),
                }),
            }
        }
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        (servers, tools)
    }

    /// Every server's listing, as [`list`](Self::list) gives it, and the
    /// tools that match `query`, best first, at most `limit` (and at most
    /// [`MAX_SEARCH_LIMIT`]): the ranking of `search_tools` over the same
    /// catalog. A server that could not be listed is left out of the
    /// ranking, and its listing says why.
    pub async fn search(&self, query: &str, limit: usize) -> (Vec<ServerListing>, Vec<Listed>) {
        let (servers, _) = self.list().await;
        let catalog = self.listings.listed_catalog();
        let found = catalog
            .search(query, None, limit.min(MAX_SEARCH_LIMIT))
            .into_iter()
            .filter_map(|hit| {
                let (server, tool) = catalog.tool(&hit.tool)?;
                Some(self.listed(server, tool))
            })
            .collect();
        (servers, found)
    }

    /// The tool `name` (`server.tool`) in full.
    pub async fn show(&self, name: &str) -> Result<Shown, ShowError> {
        let route = name.split_once('.').filter(|(server, tool)| {
            !tool.is_empty() && self.listings.servers().iter().any(|s| s == server)
        });
        let Some((server, tool)) = route else {
            return Err(ShowError::NoSuchTool(format!(
                "there is no tool `{name}`: tool names have the form `server.tool`, with a \
                 server the config names"
            )));
        };
        let found = match self.listings.lookup(server, tool).await {
            Ok(Lookup::Offered(found)) => found,
            Ok(Lookup::Quarantined(changed)) => {
                return Err(ShowError::Quarantined(format!(
                    "`{name}` is quarantined: {changed}; review it with `callgate tools diff \
                     {name}` and accept it with `callgate tools accept {name}`"
                )));
            }
            Ok(Lookup::NotListed) => {
                return Err(ShowError::NoSuchTool(format!(
                    "there is no tool `{name}`: server `{server}` does not list a tool `{tool}`"
                )));
            }
            Err(error) => {
                let message = self.secrets.text(&error.to_string());
                return Err(if error.code() == "listing_too_large" {
                    ShowError::TooLarge(message)
                } else {
                    ShowError::Unavailable(message)
                });
            }
        };
        // Written from the redacted tool, as `get_tool` writes it (CRD-003).
        let Some(shown) = self.secrets.tools(vec![found]).pop() else {
            return Err(ShowError::NoSuchTool(format!(
                "there is no tool `{name}` to show: server `{server}` lists `{tool}`, but it \
                 cannot be shown"
            )));
        };
        Ok(Shown {
            stub: python_tool_stub_pinned(server, &shown, self.listings.pins().hash().as_deref()),
            input_schema: Value::Object((*shown.input_schema).clone()),
            output_schema: shown
                .output_schema
                .as_ref()
                .map(|schema| Value::Object((**schema).clone())),
            listed: self.listed(server, &shown),
        })
    }

    /// Stops the servers.
    pub async fn stop(self) {
        self.dispatcher.shutdown().await;
    }
}
