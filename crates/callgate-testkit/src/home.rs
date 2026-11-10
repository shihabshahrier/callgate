//! Test homes: the config a test writes, and what callgate needs beside it
//! (#206, ruling 4).
//!
//! - **The lock.** From CON-004 on, callgate quarantines every tool that
//!   `callgate.lock`, next to the main config file, does not pin (#224). A
//!   test that writes a config serving the test kit's mock servers writes
//!   it with [`write_config`], which also writes the lock that pins each
//!   mock's tools as the mock lists them. A Phase 1 callgate ignores the
//!   file.
//! - **Secrets.** [`key`] gives a key in the form of callgate's own keys
//!   (`callgate.journal-mac` and those of #215, #218 and #221), and
//!   [`write_secrets_file`] writes the `file` backend's `secrets.toml`.
//!
//! The lock's format is the one proposed on #224: JSON, so that a schema's
//! `null` survives; each tool under its `server.tool` name with its `pin` and
//! the pinned definition (`tool`); keys sorted and pretty-printed.
//!
//! ```json
//! {
//!   "tools": {
//!     "repo.list_issues": {
//!       "pin": "<64 hex>",
//!       "tool": {"description": "…", "inputSchema": {…}, "name": "list_issues"}
//!     }
//!   },
//!   "version": 1
//! }
//! ```
//!
//! A pin is the lowercase hex SHA-256 of the canonical JSON (data.md,
//! "Canonical arguments") of the tool's [`PINNED_KEYS`], as callgate
//! receives them: rmcp's `Tool`, serialized, with an absent or `null` key
//! left out.

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use rmcp::model::Tool;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use toml::de::{DeTable, DeValue};

use crate::MockServer;
use crate::stdio::{Scenario, StdioMock};

/// The lock's file name, next to the main config file (#224, ruling 1).
pub const LOCK_FILE: &str = "callgate.lock";

/// The keys of a tool definition that its pin covers (#224, ruling 5).
pub const PINNED_KEYS: [&str; 6] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];

/// Writes `text` to `path`, then the lock beside it ([`write_lock`]).
/// Panics if a file cannot be written.
pub fn write_config(path: &Path, text: &str) {
    write_config_with(path, text, &[]);
}

/// [`write_config`], where `servers` gives the mock behind each
/// `[server.<name>]` that the config reaches by URL.
pub fn write_config_with(path: &Path, text: &str, servers: &[(&str, &dyn Listing)]) {
    std::fs::write(path, text).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    write_lock(path, text, servers);
}

/// Writes [`LOCK_FILE`] next to `config_path`, pinning every tool of each
/// server `config` names that is a test-kit mock: one named in `servers`, or
/// one whose `args` hold the mock's `--scenario <file>` (a
/// [`StdioMock`](crate::stdio::StdioMock)). Writes nothing when there is
/// none, or when `config` is not TOML (a test of a broken config). Panics
/// if a mock's scenario cannot be read or the lock cannot be written.
pub fn write_lock(config_path: &Path, config: &str, servers: &[(&str, &dyn Listing)]) {
    let listings = mock_listings(config, servers);
    if listings.is_empty() {
        // A config that names a mock's scenario must give a lock: a miss
        // here would only show once pinning quarantines the mock's tools.
        assert!(
            DeTable::parse(config).is_err() || !config.contains("--scenario"),
            "this config names a test-kit mock's `--scenario`, but no `[server.<name>]` \
             entry's `args` hold it:\n{config}"
        );
        return;
    }
    let dir = config_path.parent().unwrap_or(Path::new("."));
    let path = dir.join(LOCK_FILE);
    std::fs::write(&path, lock_text(&listings))
        .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

/// The lock that pins `listings`: each server's name and the tools it lists.
pub fn lock_text(listings: &[(String, Vec<Tool>)]) -> String {
    let mut tools = BTreeMap::new();
    for (server, listed) in listings {
        for tool in listed {
            let pinned = pinned(tool);
            let pin = pin_of(&pinned);
            let entry = serde_json::json!({"pin": pin, "tool": sorted(&Value::Object(pinned))});
            tools.insert(format!("{server}.{}", tool.name), entry);
        }
    }
    let lock = serde_json::json!({"version": 1, "tools": sorted(&serde_json::to_value(tools).expect("a map"))});
    let mut text = serde_json::to_string_pretty(&sorted(&lock)).expect("serialize the lock");
    text.push('\n');
    text
}

/// The pin of `tool` (module docs).
pub fn pin(tool: &Tool) -> String {
    pin_of(&pinned(tool))
}

/// A 32-byte key, base64, in the form of callgate's own keys. Derived from
/// `label`, so a test's keys are the same on every run, and differ by label.
pub fn key(label: &str) -> String {
    let digest = Sha256::digest(format!("callgate-testkit key: {label}"));
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Writes the `file` backend's `secrets.toml` at `path`, holding `secrets`
/// (name, value), readable only by its owner as callgate requires. Panics if
/// it cannot be written.
pub fn write_secrets_file(path: &Path, secrets: &[(&str, &str)]) {
    let mut text = String::new();
    for (name, value) in secrets {
        text.push_str(&format!("{} = {}\n", toml_string(name), toml_string(value)));
    }
    std::fs::write(path, text).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod {}: {e}", path.display()));
    }
}

/// A test-kit mock, by what its `tools/list` gives.
pub trait Listing {
    /// Every tool a `tools/list` gives now, in listing order.
    fn listed_tools(&self) -> Vec<Tool>;

    /// The one revision the mock answers `initialize` with, if it was given
    /// one (`MockServerBuilder::revision`, a scenario's `revision`).
    fn revision(&self) -> Option<String> {
        None
    }
}

impl Listing for MockServer {
    fn listed_tools(&self) -> Vec<Tool> {
        MockServer::listed_tools(self)
    }

    fn revision(&self) -> Option<String> {
        MockServer::revision(self).map(|version| version.as_str().to_owned())
    }
}

impl Listing for Scenario {
    fn listed_tools(&self) -> Vec<Tool> {
        self.server()
            .unwrap_or_else(|e| panic!("scenario {}: {e}", self.name))
            .listed_tools()
    }

    fn revision(&self) -> Option<String> {
        self.revision.clone()
    }
}

impl Listing for StdioMock {
    fn listed_tools(&self) -> Vec<Tool> {
        scenario_tools("this mock", &self.scenario_path().display().to_string())
    }

    fn revision(&self) -> Option<String> {
        scenario_of("this mock", &self.scenario_path().display().to_string()).revision
    }
}

/// The scenario in `file`; `server` names it in a panic.
fn scenario_of(server: &str, file: &str) -> Scenario {
    let text = std::fs::read_to_string(file)
        .unwrap_or_else(|e| panic!("read the scenario of server {server} ({file}): {e}"));
    Scenario::from_json(&text)
        .unwrap_or_else(|e| panic!("the scenario of server {server} ({file}): {e}"))
}

/// The tools the scenario in `file` lists; `server` names it in a panic.
fn scenario_tools(server: &str, file: &str) -> Vec<Tool> {
    scenario_of(server, file)
        .server()
        .unwrap_or_else(|e| panic!("the scenario of server {server} ({file}): {e}"))
        .listed_tools()
}

/// `tools` as callgate reads them from a server of `revision`, which is
/// what it pins: before 2025-06-18 a tool has no `outputSchema`, whatever
/// the mock sends (CON-001, #269).
fn as_read(revision: Option<&str>, mut tools: Vec<Tool>) -> Vec<Tool> {
    if revision.is_some_and(|revision| revision < "2025-06-18") {
        for tool in &mut tools {
            tool.output_schema = None;
        }
    }
    tools
}

/// The tools of each mock `config` names, by server name, in config order.
fn mock_listings(config: &str, servers: &[(&str, &dyn Listing)]) -> Vec<(String, Vec<Tool>)> {
    let Ok(table) = DeTable::parse(config) else {
        return Vec::new();
    };
    let Some(DeValue::Table(entries)) = table.get_ref().get("server").map(|v| v.get_ref()) else {
        return Vec::new();
    };
    let mut listings = Vec::new();
    for (name, entry) in entries.iter() {
        let name = name.get_ref().to_string();
        if let Some((_, mock)) = servers.iter().find(|(server, _)| *server == name) {
            let tools = as_read(mock.revision().as_deref(), mock.listed_tools());
            listings.push((name, tools));
        } else if let Some(file) = scenario_file(entry.get_ref()) {
            let revision = scenario_of(&name, &file).revision;
            let tools = as_read(revision.as_deref(), scenario_tools(&name, &file));
            listings.push((name, tools));
        }
    }
    listings
}

/// The file after `--scenario` in a server entry's `args`, if any.
fn scenario_file(entry: &DeValue<'_>) -> Option<String> {
    let DeValue::Table(entry) = entry else {
        return None;
    };
    let DeValue::Array(args) = entry.get("args")?.get_ref() else {
        return None;
    };
    let args: Vec<&str> = args
        .iter()
        .filter_map(|arg| match arg.get_ref() {
            DeValue::String(text) => Some(text.as_ref()),
            _ => None,
        })
        .collect();
    let at = args.iter().position(|arg| *arg == "--scenario")?;
    args.get(at + 1).map(|file| (*file).to_owned())
}

/// `tool`'s pinned keys, as callgate receives them.
fn pinned(tool: &Tool) -> Map<String, Value> {
    let value = serde_json::to_value(tool).expect("serialize a tool");
    let object = value.as_object().expect("a tool is an object");
    PINNED_KEYS
        .iter()
        .filter_map(|key| {
            object
                .get(*key)
                .filter(|value| !value.is_null())
                .map(|value| ((*key).to_owned(), value.clone()))
        })
        .collect()
}

fn pin_of(pinned: &Map<String, Value>) -> String {
    let canonical = callgate_gate::canonical_json(&Value::Object(pinned.clone()));
    Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `value` with every object's keys in sorted order, whatever order the
/// build's `serde_json` keeps.
fn sorted(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|k| (k.clone(), sorted(&map[k])))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
        other => other.clone(),
    }
}

/// `text` as a TOML basic string, with `"`, `\` and every control character
/// but tab escaped, as TOML requires (DEL included).
fn toml_string(text: &str) -> String {
    let mut out = String::from('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push('\t'),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
