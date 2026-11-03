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

use callgate_catalog::{MAX_RESULTS, python_tool_stub};
use callgate_mcp::Dispatcher;
use callgate_policy::labels::{ConditionalLabels, Hints, Labels};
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

/// How every tool can be called: directly and from scripts. Per-tool
/// calling modes (direct-only, code-only) arrive with EXP-004 (Phase 2).
pub const CALLING_MODE: &str = "both";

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
}

impl fmt::Debug for Tools {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tools")
            .field("servers", &self.listings.servers())
            .finish_non_exhaustive()
    }
}

/// Why [`Tools::open`] could not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    /// The secrets backend could not be opened, or a secret a server refers
    /// to could not be resolved: the store's code (`secret_missing`,
    /// `backend_unavailable`, …) and a message that names the server and the
    /// secret, never a value.
    Secrets {
        /// The secret store's code.
        code: &'static str,
        /// For the operator.
        message: String,
    },
    /// The servers could not be set up from the config.
    Servers(String),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secrets { message, .. } | Self::Servers(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for OpenError {}

/// One server's listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerListing {
    /// The server's name.
    pub name: String,
    /// How many usable tools it lists, or why they could not be listed
    /// (redacted).
    pub tools: Result<usize, String>,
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
}

impl fmt::Display for ShowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchTool(message) | Self::Unavailable(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ShowError {}

impl Tools {
    /// Prepares `loaded`'s servers: the secrets they refer to are loaded,
    /// as `serve` loads them. The servers start when first listed. Call it
    /// inside a tokio runtime.
    pub async fn open(loaded: Loaded) -> Result<Tools, OpenError> {
        let secrets = Arc::new(LoadedSecrets::default());
        let store = serve::open_secrets(&loaded, &secrets, loaded.uses_secrets)
            .await
            .map_err(|failure| OpenError::Secrets {
                code: failure.code,
                message: failure.message,
            })?;
        let names: Vec<String> = loaded
            .servers
            .iter()
            .map(|server| server.name().to_owned())
            .collect();
        let dispatcher = serve::dispatcher(loaded.servers, store, &secrets)
            .map_err(|error| OpenError::Servers(error.to_string()))?;
        Ok(Tools {
            listings: Listings::new(dispatcher.clone(), names, secrets.clone()),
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
        for (server, listed) in self.listings.list_all().await {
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
                    tools: Err(self.secrets.text(&error.to_string())),
                }),
            }
        }
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        (servers, tools)
    }

    /// The tools that match `query`, best first, at most `limit` (and at
    /// most [`MAX_SEARCH_LIMIT`]): the ranking of `search_tools` over the
    /// same catalog. Servers that cannot be listed are left out, as there.
    pub async fn search(&self, query: &str, limit: usize) -> Vec<Listed> {
        let catalog = self.listings.catalog().await;
        catalog
            .search(query, None, limit.min(MAX_SEARCH_LIMIT))
            .into_iter()
            .filter_map(|hit| {
                let (server, tool) = catalog.tool(&hit.tool)?;
                Some(self.listed(server, tool))
            })
            .collect()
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
                return Err(ShowError::Unavailable(
                    self.secrets.text(&error.to_string()),
                ));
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
            stub: python_tool_stub(server, &shown),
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
