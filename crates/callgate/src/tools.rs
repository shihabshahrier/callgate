//! The tools `serve` offers, for `callgate tools list`, `search` and `show`
//! (DX-001, #40).
//!
//! [`Tools::open`] starts the configured servers as `serve` starts them:
//! every secret they refer to is loaded first, so it is redacted from all
//! that is shown (CRD-003). Their tools are listed and checked as `serve`
//! lists them, searched with the catalog `search_tools` uses (DIS-001), and
//! shown with the stub `get_tool` gives (TYP-001). No journal is opened and
//! no tool is called.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use callgate_catalog::{MAX_RESULTS, python_noted_tool_stub};
use callgate_mcp::Dispatcher;
use callgate_policy::labels::{ConditionalLabels, Hints, Labels};
use callgate_secrets::{SecretError, SecretName, SecretStore, SecretString, UserId};
use rmcp::model::Tool;
use serde_json::Value;

use crate::config::Loaded;
use crate::listing::Listings;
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

/// Whether the gate uses tools' labels in its decisions. Not until GAT-003
/// wires the resolver in (Phase 2): until then, conditions that read labels
/// evaluate fail-closed, and the labels shown are what they will be.
pub const LABELS_IN_EFFECT: bool = false;

/// The configured servers, started, and the tools they offer.
pub struct Tools {
    listings: Listings,
    dispatcher: Arc<Dispatcher>,
    secrets: Arc<LoadedSecrets>,
    labels: Labels,
    trusted: BTreeSet<String>,
    /// Each tool's calling mode (EXP-004).
    modes: std::sync::Arc<crate::calling::CallingModes>,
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
    /// How it may be called: `both`, `code_only` or `direct_only`
    /// (`[expose]`, EXP-004).
    pub calling_mode: &'static str,
}

impl Tools {
    /// `server`'s tool `real` (its name as the server lists it), shown as
    /// `tool` (redacted), listed with its labels. Labels and the calling
    /// mode are those of the real name, as the gate and the calls use it.
    fn listed(&self, server: &str, real: &str, tool: &Tool) -> Listed {
        let full = format!("{server}.{real}");
        let hints = tool.annotations.as_ref().map(|hints| Hints {
            read_only: hints.read_only_hint,
            destructive: hints.destructive_hint,
            open_world: hints.open_world_hint,
        });
        let resolved = self
            .labels
            .resolve(&full, self.trusted.contains(server), hints);
        Listed {
            name: format!("{server}.{}", tool.name),
            server: server.to_owned(),
            description: tool.description.as_deref().unwrap_or_default().to_owned(),
            labels: resolved.labels().iter().cloned().collect(),
            conditional_labels: resolved.conditional(),
            calling_mode: self.modes.mode(&full).as_str(),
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
}

impl fmt::Display for ShowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchTool(message) | Self::Unavailable(message) | Self::TooLarge(message) => {
                f.write_str(message)
            }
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
        let dispatcher = serve::dispatcher(loaded.servers, store, &secrets, loaded.listing)
            .map_err(|error| OpenError(error.to_string()))?;
        let modes = std::sync::Arc::new(loaded.calling_modes);
        let listings = Listings::new(dispatcher.clone(), names, secrets.clone());
        listings.set_modes(modes.clone());
        Ok(Tools {
            listings,
            dispatcher,
            secrets,
            labels: loaded.labels,
            trusted: loaded.trusted_servers,
            modes,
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
                    let shown: Vec<Listed> = listed
                        .into_iter()
                        .filter_map(|tool| {
                            let shown = self.secrets.tools(vec![tool.clone()]).pop()?;
                            Some(self.listed(&server, &tool.name, &shown))
                        })
                        .collect();
                    servers.push(ServerListing {
                        name: server.clone(),
                        tools: Ok(shown.len()),
                    });
                    tools.extend(shown);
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
        let (servers, listed) = self.list().await;
        let catalog = self.listings.listed_catalog();
        // The catalog holds redacted tools; each hit is shown as `list`
        // lists it, with the labels and mode of its real name.
        let found = catalog
            .search(query, None, limit.min(MAX_SEARCH_LIMIT))
            .into_iter()
            .filter_map(|hit| listed.iter().find(|tool| tool.name == hit.tool).cloned())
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
            Ok(Some(found)) => found,
            Ok(None) => {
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
            stub: python_noted_tool_stub(server, &shown, self.listings.note(server, tool).as_ref()),
            input_schema: Value::Object((*shown.input_schema).clone()),
            output_schema: shown
                .output_schema
                .as_ref()
                .map(|schema| Value::Object((**schema).clone())),
            listed: self.listed(server, tool, &shown),
        })
    }

    /// Stops the servers.
    pub async fn stop(self) {
        self.dispatcher.shutdown().await;
    }
}
