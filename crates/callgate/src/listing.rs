//! The tools each downstream server offers, as `serve` and `callgate tools`
//! see them: listed through the dispatcher, checked (names), pinned, kept,
//! and searched through a catalog built from their redacted listings
//! (DIS-001, CRD-003).
//!
//! Every listing passes through [`Listings::keep`], which checks each tool
//! against `callgate.lock` (CON-004; interface.md, "Pinning"). A tool that
//! is new, or changed against its pin, is quarantined: it is in no tool
//! list, catalog or stub, and a call to it is refused before the gate with
//! `tool_quarantined`. The listing records what an operator would accept
//! (the store's pending tools), so `callgate tools diff` and `accept` work
//! from what was listed. A script keeps the bare name of a tool that
//! changed (its pinned name), so a call to it reaches the host, which
//! refuses and journals it; a new tool's name is not given to scripts.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use callgate_catalog::lock::{Pinning, definition};
use callgate_catalog::{Catalog, python_functions, python_stub_pinned};
use callgate_journal::{PendingKind, PendingTool};
use callgate_mcp::{DispatchError, Dispatcher};
use rmcp::model::Tool;
use tokio::task::JoinSet;

use crate::pins::Pins;
use crate::redaction::LoadedSecrets;

/// Longest downstream tool name used, in characters (the MCP guidance for
/// tool names).
const MAX_TOOL_NAME_CHARS: usize = 128;

/// What [`Listings::lookup`] finds for a tool name.
#[derive(Debug, Clone)]
pub(crate) enum Lookup {
    /// The server offers the tool.
    Offered(Tool),
    /// The server lists the tool, but it is quarantined: what changed
    /// ([`Pinning::summary`]), never the values.
    Quarantined(String),
    /// The server lists no tool by that name.
    NotListed,
}

/// The servers, and the tools each offers as last listed.
pub(crate) struct Listings {
    dispatcher: Arc<Dispatcher>,
    /// Server names, in the order the config lists them.
    servers: Vec<String>,
    /// Each server's tools as last listed, quarantined ones included.
    tools: Mutex<BTreeMap<String, Vec<Tool>>>,
    /// Each server's quarantined tools, by name, as `tools` checks against
    /// the lock in force.
    quarantined: Mutex<BTreeMap<String, BTreeMap<String, Pinning>>>,
    /// Each server's pending tools as last recorded, so a listing that finds
    /// the same writes nothing.
    recorded: Mutex<BTreeMap<String, Vec<PendingTool>>>,
    /// The lock, and the store pending tools are recorded in.
    pins: Arc<Pins>,
    /// The catalog of `tools`, redacted, built when first needed after they
    /// changed or a secret was loaded, with the secrets' generation it was
    /// built at.
    catalog: Mutex<Option<(u64, Arc<Catalog>)>>,
    /// What is redacted from every tool list and catalog (CRD-003).
    secrets: Arc<LoadedSecrets>,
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
        pins: Arc<Pins>,
    ) -> Self {
        Self {
            dispatcher,
            servers,
            tools: Mutex::new(BTreeMap::new()),
            quarantined: Mutex::new(BTreeMap::new()),
            recorded: Mutex::new(BTreeMap::new()),
            pins,
            catalog: Mutex::new(None),
            secrets,
        }
    }

    /// The server names, in config order.
    pub(crate) fn servers(&self) -> &[String] {
        &self.servers
    }

    /// The lock, and where pending tools are recorded.
    pub(crate) fn pins(&self) -> &Pins {
        &self.pins
    }

    /// Keeps `tools` as `server`'s listing, checked against the lock.
    async fn keep(&self, server: &str, tools: &[Tool]) {
        lock(&self.tools).insert(server.to_owned(), tools.to_vec());
        self.check(server).await;
        *lock(&self.catalog) = None;
    }

    /// Reads the lock again if its file changed; when its pins did, checks
    /// every kept listing against them.
    async fn refresh(&self) {
        if !self.pins.refresh() {
            return;
        }
        let servers: Vec<String> = lock(&self.tools).keys().cloned().collect();
        for server in servers {
            self.check(&server).await;
        }
        *lock(&self.catalog) = None;
    }

    /// Checks `server`'s kept listing against the lock in force: which of
    /// its tools are quarantined, and what an operator would accept, which
    /// is recorded when it differs from what was recorded last.
    async fn check(&self, server: &str) {
        let pinned = self.pins.lock();
        let tools = lock(&self.tools).get(server).cloned().unwrap_or_default();
        let mut quarantined = BTreeMap::new();
        let mut pending = Vec::new();
        for tool in &tools {
            let pinning = pinned.check(server, tool);
            if pinning == Pinning::Pinned {
                continue;
            }
            pending.push(self.pending(server, tool, &pinning));
            quarantined.insert(tool.name.to_string(), pinning);
        }
        let prefix = format!("{server}.");
        for key in pinned.tools().keys() {
            if let Some(name) = key.strip_prefix(&prefix)
                && !tools.iter().any(|tool| tool.name == name)
            {
                pending.push(PendingTool {
                    server: server.to_owned(),
                    tool: name.to_owned(),
                    kind: PendingKind::Removed,
                    pin: None,
                    definition: None,
                    fields: Vec::new(),
                    holds_secret: false,
                });
            }
        }
        pending.sort_by(|a, b| a.tool.cmp(&b.tool));
        lock(&self.quarantined).insert(server.to_owned(), quarantined);
        if lock(&self.recorded).get(server) == Some(&pending) {
            return;
        }
        match self.pins.pending().replace(server, &pending).await {
            Ok(()) => {
                lock(&self.recorded).insert(server.to_owned(), pending);
            }
            Err(error) => tracing::error!(
                server = %server,
                error = %error,
                "the server's quarantined tools could not be recorded for `callgate tools diff`",
            ),
        }
    }

    /// What an operator would accept for `server`'s quarantined `tool`: its
    /// pin, and its definition as shown, redacted.
    fn pending(&self, server: &str, tool: &Tool, pinning: &Pinning) -> PendingTool {
        let listed = definition(tool);
        let shown = self
            .secrets
            .tools(vec![tool.clone()])
            .pop()
            .map(|shown| definition(&shown));
        let (kind, fields) = match pinning {
            Pinning::Changed(fields) => (
                PendingKind::Changed,
                fields.iter().map(|field| (*field).to_owned()).collect(),
            ),
            _ => (PendingKind::New, Vec::new()),
        };
        PendingTool {
            server: server.to_owned(),
            tool: tool.name.to_string(),
            kind,
            pin: Some(callgate_catalog::lock::pin(&listed)),
            holds_secret: shown.as_ref() != Some(&listed),
            definition: shown,
            fields,
        }
    }

    /// Each of `tools` as shown, redacted, beside it; a tool redaction
    /// leaves unusable is left out.
    fn shown<'t>(&self, tools: Vec<&'t Tool>) -> (Vec<&'t Tool>, Vec<Tool>) {
        tools
            .into_iter()
            .filter_map(|tool| {
                let shown = self.secrets.tools(vec![tool.clone()]).pop()?;
                Some((tool, shown))
            })
            .unzip()
    }

    /// Whether `server`'s `tool` is quarantined, and why.
    fn quarantine(&self, server: &str, tool: &str) -> Option<Pinning> {
        lock(&self.quarantined)
            .get(server)
            .and_then(|tools| tools.get(tool))
            .cloned()
    }

    /// `tools` without the quarantined ones of `server`.
    fn offered(&self, server: &str, tools: Vec<Tool>) -> Vec<Tool> {
        let quarantined = lock(&self.quarantined);
        let Some(held) = quarantined.get(server) else {
            return tools;
        };
        tools
            .into_iter()
            .filter(|tool| !held.contains_key(tool.name.as_ref()))
            .collect()
    }

    /// `server`'s offered tools, listed now, and kept.
    pub(crate) async fn list(&self, server: &str) -> Result<Vec<Tool>, DispatchError> {
        self.refresh().await;
        let tools = usable(server, self.dispatcher.list_tools(server).await?);
        self.keep(server, &tools).await;
        Ok(self.offered(server, tools))
    }

    /// Every server's offered tools, listed now and at once, in config
    /// order, and kept.
    pub(crate) async fn list_all(&self) -> Vec<(String, Result<Vec<Tool>, DispatchError>)> {
        self.refresh().await;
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
                    self.keep(server, &tools).await;
                    Ok(self.offered(server, tools))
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

    /// `server`'s tool `tool` in its last listing, if it has it.
    fn known(&self, server: &str, tool: &str) -> Option<Lookup> {
        let found = lock(&self.tools)
            .get(server)
            .and_then(|tools| tools.iter().find(|t| t.name == tool).cloned())?;
        Some(match self.quarantine(server, tool) {
            Some(pinning) => Lookup::Quarantined(pinning.summary().unwrap_or_default()),
            None => Lookup::Offered(found),
        })
    }

    /// `server`'s tool `tool`: from its last listing, or, when that does not
    /// have it, from a new one.
    pub(crate) async fn lookup(&self, server: &str, tool: &str) -> Result<Lookup, DispatchError> {
        self.refresh().await;
        if let Some(found) = self.known(server, tool) {
            return Ok(found);
        }
        self.list(server).await?;
        Ok(self.known(server, tool).unwrap_or(Lookup::NotListed))
    }

    /// The catalog of every server's tools (DIS-001), built from their
    /// redacted listings, so neither search results nor descriptions hold a
    /// loaded secret (CRD-003). Servers not listed yet are listed first.
    pub(crate) async fn catalog(&self) -> Arc<Catalog> {
        self.refresh().await;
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
        let listed: Vec<(String, Vec<Tool>)> = listed
            .into_iter()
            .map(|(server, tools)| {
                let offered = self.offered(&server, tools);
                (server, offered)
            })
            .collect();
        let entries: Vec<(String, Tool)> = listed
            .into_iter()
            .flat_map(|(server, tools)| {
                self.secrets
                    .tools(tools)
                    .into_iter()
                    .map(move |tool| (server.clone(), tool))
            })
            .collect();
        let catalog = Arc::new(Catalog::new(entries).lock_hash(self.pins.hash()));
        *lock(&self.catalog) = Some((generation, catalog.clone()));
        catalog
    }

    /// What a script may call: the stubs of every server's offered tools
    /// (written from their redacted listings, so no secret enters the
    /// worker), and for each function in them, as the script calls it
    /// (`module.function`), the tool it is (`server.tool`). A tool that
    /// changed since it was pinned keeps a bare `def` of its pinned name, so
    /// a call to it reaches the host and is refused (module docs). Servers
    /// not listed yet are listed first. No two servers share an identifier:
    /// `callgate check` refuses such a config.
    pub(crate) async fn script_tools(&self) -> (String, Vec<(String, String)>) {
        self.refresh().await;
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
        let hash = self.pins.hash();
        let mut stubs = String::new();
        let mut names = Vec::new();
        for server in &self.servers {
            let Some(tools) = listed.get(server) else {
                continue;
            };
            let module = callgate_proto::python::identifier(server);
            let (offered, changed): (Vec<&Tool>, Vec<&Tool>) = tools
                .iter()
                .partition(|tool| self.quarantine(server, &tool.name).is_none());
            let changed: Vec<&Tool> = changed
                .into_iter()
                .filter(|tool| {
                    matches!(
                        self.quarantine(server, &tool.name),
                        Some(Pinning::Changed(_))
                    )
                })
                .collect();
            let (raw, shown) = self.shown(offered);
            let (held_raw, held_shown) = self.shown(changed);
            stubs.push_str(&python_stub_pinned(server, &shown, hash.as_deref()));
            stubs.push('\n');
            // Names are claimed in this order, so the offered tools keep the
            // names their stub gives them.
            let all: Vec<Tool> = shown.iter().chain(&held_shown).cloned().collect();
            let functions = python_functions(&all);
            for (tool, function) in raw.iter().chain(&held_raw).zip(&functions) {
                names.push((
                    format!("{module}.{function}"),
                    format!("{server}.{}", tool.name),
                ));
            }
            for function in functions.iter().skip(shown.len()) {
                stubs.push_str(&format!(
                    "\n# Quarantined until an operator accepts it: every call is refused.\n\
                     def {function}(**arguments) -> Any: ...\n"
                ));
            }
        }
        (stubs, names)
    }
}

/// The tools of `server` that can be used: each name 1 to 128
/// characters of letters, digits, `_`, `-` and `.`, and the first of any
/// duplicates. Tool names come from the server, so they are checked.
pub(crate) fn usable(server: &str, tools: Vec<Tool>) -> Vec<Tool> {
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
