//! The tools each downstream server offers, as `serve` and `callgate tools`
//! see them: listed through the dispatcher, checked (names), kept, and
//! searched through a catalog built from their redacted listings (DIS-001,
//! CRD-003).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use callgate_catalog::{Catalog, Note, python_functions, python_noted_stub};
use callgate_mcp::{DispatchError, Dispatcher};
use rmcp::model::Tool;
use tokio::task::JoinSet;

use crate::calling::CallingModes;
use crate::redaction::LoadedSecrets;

/// Longest downstream tool name used, in characters (the MCP guidance for
/// tool names).
const MAX_TOOL_NAME_CHARS: usize = 128;

/// The servers, and the tools each offers as last listed.
pub(crate) struct Listings {
    dispatcher: Arc<Dispatcher>,
    /// Server names, in the order the config lists them.
    servers: Vec<String>,
    /// Each server's tools as last listed.
    tools: Mutex<BTreeMap<String, Vec<Tool>>>,
    /// The catalog of `tools`, redacted, built when first needed after they
    /// changed or a secret was loaded, with the secrets' generation it was
    /// built at.
    catalog: Mutex<Option<(u64, Arc<Catalog>)>>,
    /// What is redacted from every tool list and catalog (CRD-003).
    secrets: Arc<LoadedSecrets>,
    /// Each tool's calling mode, which its stub states (EXP-004).
    modes: Mutex<Arc<CallingModes>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Listings {
    pub(crate) fn new(
        dispatcher: Arc<Dispatcher>,
        servers: Vec<String>,
        secrets: Arc<LoadedSecrets>,
    ) -> Self {
        Self {
            dispatcher,
            servers,
            tools: Mutex::new(BTreeMap::new()),
            catalog: Mutex::new(None),
            secrets,
            modes: Mutex::new(Arc::new(CallingModes::default())),
        }
    }

    /// Sets each tool's calling mode, which stubs and the catalog state.
    pub(crate) fn set_modes(&self, modes: Arc<CallingModes>) {
        *lock(&self.modes) = modes;
        *lock(&self.catalog) = None;
    }

    /// What the stub of `server`'s tool `tool` says besides its
    /// description: that it is code only or direct only (EXP-004).
    pub(crate) fn note(&self, server: &str, tool: &str) -> Option<Note> {
        lock(&self.modes).mode(&format!("{server}.{tool}")).note()
    }

    /// The server names, in config order.
    pub(crate) fn servers(&self) -> &[String] {
        &self.servers
    }

    /// Keeps `tools` as `server`'s listing.
    fn keep(&self, server: &str, tools: &[Tool]) {
        lock(&self.tools).insert(server.to_owned(), tools.to_vec());
        *lock(&self.catalog) = None;
    }

    /// `server`'s usable tools, listed now, and kept.
    pub(crate) async fn list(&self, server: &str) -> Result<Vec<Tool>, DispatchError> {
        let tools = usable(server, self.dispatcher.list_tools(server).await?);
        self.keep(server, &tools);
        Ok(tools)
    }

    /// Every server's usable tools, listed now and at once, in config
    /// order, and kept.
    pub(crate) async fn list_all(&self) -> Vec<(String, Result<Vec<Tool>, DispatchError>)> {
        let mut listing = JoinSet::new();
        for server in &self.servers {
            let dispatcher = self.dispatcher.clone();
            let server = server.clone();
            listing.spawn(async move {
                let tools = dispatcher.list_tools(&server).await;
                (server, tools)
            });
        }
        let mut listed = HashMap::new();
        while let Some(joined) = listing.join_next().await {
            if let Ok((server, tools)) = joined {
                listed.insert(server, tools);
            }
        }
        let mut out = Vec::new();
        for server in &self.servers {
            let tools = match listed.remove(server) {
                Some(Ok(tools)) => {
                    let tools = usable(server, tools);
                    self.keep(server, &tools);
                    Ok(tools)
                }
                Some(Err(error)) => {
                    tracing::warn!(
                        server = %server,
                        error = %error,
                        "the server's tools could not be listed; they are left out",
                    );
                    Err(error)
                }
                None => {
                    tracing::warn!(
                        server = %server,
                        "listing the server's tools stopped; they are left out",
                    );
                    continue;
                }
            };
            out.push((server.clone(), tools));
        }
        out
    }

    /// `server`'s tool `tool`: from its last listing, or, when that does not
    /// have it, from a new one.
    pub(crate) async fn lookup(
        &self,
        server: &str,
        tool: &str,
    ) -> Result<Option<Tool>, DispatchError> {
        let known = lock(&self.tools)
            .get(server)
            .and_then(|tools| tools.iter().find(|t| t.name == tool).cloned());
        if known.is_some() {
            return Ok(known);
        }
        let tools = self.list(server).await?;
        Ok(tools.into_iter().find(|t| t.name == tool))
    }

    /// The catalog of every server's tools (DIS-001), built from their
    /// redacted listings, so neither search results nor descriptions hold a
    /// loaded secret (CRD-003). Servers not listed yet are listed first.
    pub(crate) async fn catalog(&self) -> Arc<Catalog> {
        let generation = self.secrets.generation();
        if let Some((built, catalog)) = lock(&self.catalog).clone()
            && built == generation
        {
            return catalog;
        }
        let missing = {
            let tools = lock(&self.tools);
            self.servers
                .iter()
                .any(|server| !tools.contains_key(server))
        };
        if missing {
            self.list_all().await;
        }
        self.listed_catalog()
    }

    /// The catalog of the tools listed so far, redacted, without listing
    /// any server again (one that failed stays left out).
    pub(crate) fn listed_catalog(&self) -> Arc<Catalog> {
        let generation = self.secrets.generation();
        if let Some((built, catalog)) = lock(&self.catalog).clone()
            && built == generation
        {
            return catalog;
        }
        let listed: Vec<(String, Vec<Tool>)> = lock(&self.tools)
            .iter()
            .map(|(server, tools)| (server.clone(), tools.clone()))
            .collect();
        // A note is looked up by the tool's real name, which redaction may
        // change.
        let entries: Vec<(String, Tool, Option<Note>)> = listed
            .into_iter()
            .flat_map(|(server, tools)| {
                tools
                    .into_iter()
                    .filter_map(|tool| {
                        let note = self.note(&server, &tool.name);
                        let shown = self.secrets.tools(vec![tool]).pop()?;
                        Some((server.clone(), shown, note))
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let catalog = Arc::new(Catalog::noted(entries));
        *lock(&self.catalog) = Some((generation, catalog.clone()));
        catalog
    }

    /// What a script may call: the stubs of every server's tools (written
    /// from their redacted listings, so no secret enters the worker), and
    /// for each function in them, as the script calls it
    /// (`module.function`), the tool it is (`server.tool`). Servers not
    /// listed yet are listed first. No two servers share an identifier:
    /// `callgate check` refuses such a config.
    pub(crate) async fn script_tools(&self) -> (String, Vec<(String, String)>) {
        let missing = {
            let tools = lock(&self.tools);
            self.servers
                .iter()
                .any(|server| !tools.contains_key(server))
        };
        if missing {
            self.list_all().await;
        }
        let listed = lock(&self.tools).clone();
        let mut stubs = String::new();
        let mut names = Vec::new();
        for server in &self.servers {
            let Some(tools) = listed.get(server) else {
                continue;
            };
            let module = callgate_proto::python::identifier(server);
            let (raw, shown): (Vec<&Tool>, Vec<Tool>) = tools
                .iter()
                .filter_map(|tool| {
                    let shown = self.secrets.tools(vec![tool.clone()]).pop()?;
                    Some((tool, shown))
                })
                .unzip();
            let notes: Vec<Option<Note>> = raw
                .iter()
                .map(|tool| self.note(server, &tool.name))
                .collect();
            stubs.push_str(&python_noted_stub(server, &shown, &notes));
            stubs.push('\n');
            for (tool, function) in raw.into_iter().zip(python_functions(&shown)) {
                names.push((
                    format!("{module}.{function}"),
                    format!("{server}.{}", tool.name),
                ));
            }
        }
        (stubs, names)
    }
}

/// The tools of `server` that can be used: each name 1 to 128
/// characters of letters, digits, `_`, `-` and `.`, and the first of any
/// duplicates. Tool names come from the server, so they are checked.
fn usable(server: &str, tools: Vec<Tool>) -> Vec<Tool> {
    let mut seen = HashSet::new();
    tools
        .into_iter()
        .filter(|tool| {
            let name = tool.name.as_ref();
            let valid = (1..=MAX_TOOL_NAME_CHARS).contains(&name.chars().count())
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
            if !valid {
                tracing::warn!(server, "a tool with an invalid name is left out");
                return false;
            }
            if !seen.insert(name.to_owned()) {
                tracing::warn!(server, tool = name, "a duplicate tool is left out");
                return false;
            }
            true
        })
        .collect()
}
