//! `callgate init` (CON-002, #17): imports the MCP servers that Claude Code,
//! Cursor, Claude Desktop, Codex and VS Code (with the Copilot harness's file)
//! are configured with into a new `callgate.toml`, moves the literal secrets
//! in their configs into the secret store, and rewires each client file to
//! one callgate entry, after a private backup. Only the imported entries
//! change, by compare-and-swap, so what a client writes to the rest of its
//! file meanwhile is kept, byte for byte; `callgate init --undo` puts the
//! original entries back the same way.
//!
//! Client configs are untrusted input: each file is read with a size limit
//! and parsed strictly, and every server entry is checked before anything is
//! written. Nothing changes unless the whole import can be done. Values from
//! `env` and headers are treated as secrets and never printed.

mod fields;
mod formats;
mod paths;
mod printed;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use callgate::client_files::value_span;
use callgate::config;
use callgate::secrets::{
    EnvStore, ExposeSecret, FileStore, MIN_SECRET_CHARS, SecretName, SecretStore, SecretString,
    env_var_name,
};
use callgate::serve::{HostKey, JOURNAL_MAC, host_keys};
use callgate_proto::private_key::private_key_place;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{Output, block_on, codes};

use formats::{Cut, Loaded};
use paths::{Dialect, Format, Source};

/// The largest client config read (`~/.claude.json` keeps history too).
const MAX_CLIENT_FILE: u64 = 64 * 1024 * 1024;
/// The most servers one `mcpServers` object may hold.
const MAX_SERVERS: usize = 1000;
/// The longest command, argument, URL or value accepted from a client.
const MAX_TEXT: usize = 64 * 1024;
/// What `init` holds as secrets in one run, every client file's values in
/// all (CON-002): each value is at most [`MAX_TEXT`], and every value held
/// is redacted from a panic's message, so their total is bounded too.
const MAX_HELD: u64 = 1024 * 1024;
/// The longest server or secret name callgate writes.
const MAX_NAME: usize = 64;

/// What `callgate init` was asked to do.
pub struct Options {
    pub dry_run: bool,
    pub undo: bool,
    /// `--client`: one client, or every client whose files exist.
    pub client: Option<Client>,
    pub store: Store,
    /// `--config`: where to write the config [default: ./callgate.toml].
    pub config: Option<PathBuf>,
}

/// A client callgate imports from: Phase 1's two, and Phase 3's (#17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client {
    ClaudeCode,
    Cursor,
    ClaudeDesktop,
    Codex,
    /// VS Code, with the Copilot harness's file it reads.
    Vscode,
    Goose,
}

impl Client {
    /// Every client, in the order `init` reads them and names the programs
    /// that read a file.
    const ALL: [Client; 6] = [
        Client::ClaudeCode,
        Client::Cursor,
        Client::ClaudeDesktop,
        Client::Codex,
        Client::Vscode,
        Client::Goose,
    ];

    pub fn parse(flag: &str) -> Option<Client> {
        Client::ALL.into_iter().find(|client| client.flag() == flag)
    }

    fn label(self) -> &'static str {
        match self {
            Client::ClaudeCode => "Claude Code",
            Client::Cursor => "Cursor",
            Client::ClaudeDesktop => "Claude Desktop",
            Client::Codex => "Codex",
            Client::Vscode => "VS Code",
            Client::Goose => "goose",
        }
    }

    /// The client as `--client` names it.
    fn flag(self) -> &'static str {
        match self {
            Client::ClaudeCode => "claude-code",
            Client::Cursor => "cursor",
            Client::ClaudeDesktop => "claude-desktop",
            Client::Codex => "codex",
            Client::Vscode => "vscode",
            Client::Goose => "goose",
        }
    }
}

/// The secret store the imported secrets go to (`init --secrets`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Store {
    Keychain,
    Env,
    File,
}

impl Store {
    pub fn parse(flag: &str) -> Option<Store> {
        match flag {
            "keychain" => Some(Store::Keychain),
            "env" => Some(Store::Env),
            "file" => Some(Store::File),
            _ => None,
        }
    }

    fn backend(self) -> &'static str {
        match self {
            Store::Keychain => "keychain",
            Store::Env => "env",
            Store::File => "file",
        }
    }
}

/// Why `init` stopped: its code ([`codes`]) and message, printed as
/// `callgate init: error: …`, exit 1, and with `--json` as the document's
/// `error`.
#[derive(Debug)]
struct Failure {
    code: &'static str,
    message: String,
    /// Lines after the message, each printed on a line of its own: what to
    /// add to a secret store.
    lines: Vec<String>,
}

impl Failure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            lines: Vec::new(),
        }
    }

    /// A failure whose message is followed by `lines`, each on a line of its
    /// own.
    fn listing(code: &'static str, message: impl Into<String>, lines: Vec<String>) -> Self {
        Self {
            lines,
            ..Self::new(code, message)
        }
    }

    /// The message with its lines, as the `--json` document gives it.
    fn whole(&self) -> String {
        let mut whole = self.message.clone();
        for line in &self.lines {
            whole.push_str("\n  ");
            whole.push_str(line);
        }
        whole
    }

    /// A file or directory cannot be read, or one of callgate's own files
    /// written (`io_error`).
    fn io(message: impl Into<String>) -> Self {
        Self::new(codes::IO_ERROR, message)
    }

    /// A server entry cannot be imported as it is (`invalid_server`).
    fn server(message: impl Into<String>) -> Self {
        Self::new(codes::INVALID_SERVER, message)
    }

    /// A client file, or its backup, is not JSON callgate can use
    /// (`invalid_client_file`).
    fn client_file(message: impl Into<String>) -> Self {
        Self::new(codes::INVALID_CLIENT_FILE, message)
    }

    /// A client file could not be backed up, changed or restored
    /// (`file_changed`).
    fn file(message: impl Into<String>) -> Self {
        Self::new(codes::FILE_CHANGED, message)
    }

    /// The same failure, with `more` after its message.
    fn and(self, more: &str) -> Self {
        Self {
            message: format!("{}{more}", self.message),
            ..self
        }
    }
}

/// `callgate init`.
pub fn run(options: &Options, output: Output) -> ExitCode {
    let mut report = Report::new(output);
    let result = if options.undo {
        undo(&mut report)
    } else {
        import(options, &mut report)
    };
    match result {
        Ok(()) => {
            report.finish(None);
            ExitCode::SUCCESS
        }
        Err(failure) => {
            printed::failure(output.label("error"), &failure.message, &failure.lines);
            report.finish(Some(&failure));
            ExitCode::FAILURE
        }
    }
}

/// What `init` tells the user (DX-001): lines on stdout as it goes, none
/// with `--quiet`, or with `--json` one document at the end, also on
/// failure (docs/reference/cli.md). Warnings and errors go to stderr.
struct Report {
    output: Output,
    document: Map<String, Value>,
}

impl Report {
    fn new(output: Output) -> Self {
        Self {
            output,
            document: Map::new(),
        }
    }

    /// A line for people, on stdout.
    fn line(&self, text: impl std::fmt::Display) {
        if !self.output.json && !self.output.quiet {
            printed::line(&text.to_string());
        }
    }

    /// A warning, on stderr, and in the document's `warnings`.
    fn warn(&mut self, text: String) {
        printed::warning(self.output.label("warning"), &text);
        self.push("warnings", Value::String(text));
    }

    fn set(&mut self, key: &str, value: Value) {
        self.document.insert(key.to_owned(), value);
    }

    fn push(&mut self, key: &str, value: Value) {
        if let Value::Array(items) = self
            .document
            .entry(key.to_owned())
            .or_insert_with(|| Value::Array(Vec::new()))
        {
            items.push(value);
        }
    }

    fn finish(mut self, error: Option<&Failure>) {
        if !self.output.json {
            return;
        }
        if let Some(failure) = error {
            self.set(
                "error",
                json!({ "code": failure.code, "message": failure.whole() }),
            );
        }
        printed::document(&Value::Object(self.document));
    }
}

// --- reading the clients ---------------------------------------------------------

/// An `mcpServers` object in a client file: its path of object keys, and
/// its scope as the client calls it.
type Place = (Vec<String>, &'static str);

/// One client file that has servers to import.
struct ClientFile {
    source: Source,
    /// The file as read, for the backup.
    bytes: Vec<u8>,
    loaded: Loaded,
    /// The servers objects imported from, each with the entries that leave
    /// it.
    cuts: Vec<Cut>,
}

/// A server to import.
struct Server {
    /// Index into the files.
    file: usize,
    scope: &'static str,
    /// The name in the client's config.
    original: String,
    /// The name in `callgate.toml`.
    name: String,
    transport: Transport,
}

/// A server neither imported nor removed: a disabled Codex server (answer 3
/// of 8109468138).
struct Skipped {
    name: String,
    client: &'static str,
    path: PathBuf,
    reason: &'static str,
}

enum Transport {
    Stdio {
        command: String,
        args: Vec<String>,
        env: Vec<(String, Setting)>,
        /// Variables the server gets from callgate's own environment
        /// (Codex's `env_vars`, #17).
        env_inherit: Vec<String>,
    },
    Http {
        url: String,
        legacy_sse: bool,
        /// `Authorization: Bearer <token>`, as `auth`.
        auth: Option<Setting>,
        /// Every other header, as `headers` (#17).
        headers: Vec<(String, Setting)>,
    },
}

/// A value that goes into `callgate.toml`: a reference to a secret, or a
/// literal too short to be a credential (below [`MIN_SECRET_CHARS`]).
enum Setting {
    Secret {
        name: SecretName,
        value: SecretString,
    },
    /// A secret whose value is in no file: a VS Code input
    /// (`${input:<id>}`), which the editor asks for, or goose's `env_keys`,
    /// whose values goose keeps itself. The store must hold it before
    /// `init` goes on (answer 2 of 8109468138; 8113532998, ruling 1).
    Missing {
        name: SecretName,
        from: Unfilled,
    },
    Literal(String),
}

/// Where a secret whose value is in no file comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Unfilled {
    /// A VS Code input, by its id.
    Input(String),
    /// goose's `env_keys` entries the value is made of, by name, and what
    /// the value is when it is more than one entry's value alone (the whole
    /// value of a header, with the entries filled in): `None` when it is
    /// that one entry's value (the reviewer's second read of #718).
    GooseKeys {
        keys: Vec<String>,
        holds: Option<String>,
    },
}

impl Unfilled {
    /// What the secret's value is, for the line that says to add it.
    fn note(&self) -> String {
        match self {
            Unfilled::Input(_) => INPUT_NOTE.to_owned(),
            Unfilled::GooseKeys { keys, holds } => {
                let named = keys
                    .iter()
                    .map(|key| format!("`{key}`"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let entries = if keys.len() == 1 { "entry" } else { "entries" };
                match (keys.as_slice(), holds) {
                    ([key], None) => {
                        format!("goose's `env_keys` entry `{key}`: the value you gave goose for it")
                    }
                    (_, Some(holds)) => {
                        format!("{holds}, with goose's `env_keys` {entries} {named} filled in")
                    }
                    (_, None) => {
                        format!("the value with goose's `env_keys` {entries} {named} filled in")
                    }
                }
            }
        }
    }

    /// The same, for the plan's line.
    fn short(&self) -> &'static str {
        match self {
            Unfilled::Input(_) => "a VS Code input, to set yourself",
            Unfilled::GooseKeys { .. } => "from goose's `env_keys`, to set yourself",
        }
    }

    /// The same, for `--json`.
    fn json(&self) -> (&'static str, Value) {
        match self {
            Unfilled::Input(id) => ("input", json!(id)),
            Unfilled::GooseKeys { keys, .. } => ("env_keys", json!(keys)),
        }
    }
}

/// The client file at `path`, or `None` when it does not exist.
fn read_client_file(path: &Path) -> Result<Option<(Vec<u8>, Value)>, Failure> {
    let Some(bytes) = read_bytes(path)? else {
        return Ok(None);
    };
    let json = parse_json(path, &bytes)?;
    Ok(Some((bytes, json)))
}

/// The regular file at `path`, at most [`MAX_CLIENT_FILE`] bytes, or `None`
/// when it does not exist.
fn read_bytes(path: &Path) -> Result<Option<Vec<u8>>, Failure> {
    let shown = path.display();
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::io(format!("cannot read {shown}: {error}"))),
    };
    let metadata = file
        .metadata()
        .map_err(|error| Failure::io(format!("cannot read {shown}: {error}")))?;
    if !metadata.is_file() {
        return Err(Failure::io(format!("{shown} is not a regular file")));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CLIENT_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Failure::io(format!("cannot read {shown}: {error}")))?;
    if bytes.len() as u64 > MAX_CLIENT_FILE {
        return Err(Failure::io(format!("{shown} is larger than 64 MiB")));
    }
    Ok(Some(bytes))
}

/// `bytes`, the file at `path`, as JSON. The parser's message names a line
/// and column, never a value. A file with a key serde_json keeps for itself
/// is refused: that object can read as another value, and the file would be
/// written back changed (#588).
fn parse_json(path: &Path, bytes: &[u8]) -> Result<Value, Failure> {
    parse_json_as(path, bytes, "JSON")
}

/// [`parse_json`], naming the file's format (`JSONC` for a blanked JSONC
/// text) when it does not parse.
fn parse_json_as(path: &Path, bytes: &[u8], format: &str) -> Result<Value, Failure> {
    refuse_byte_order_mark(path, bytes, format)?;
    if let Some(found) = private_key_place(bytes) {
        return Err(Failure::client_file(format!(
            "{} has the key `{}`, which serde_json keeps for itself (line {}, column {}); rename or \
             remove it",
            path.display(),
            found.name,
            found.line,
            found.column
        )));
    }
    serde_json::from_slice(bytes).map_err(|error| {
        Failure::client_file(format!(
            "{} is not valid {format} (line {}, column {})",
            path.display(),
            error.line(),
            error.column()
        ))
    })
}

/// A file that starts with a byte order mark (U+FEFF) is refused, in the
/// same words whatever its `format` (JSON, JSONC or TOML), naming the mark.
fn refuse_byte_order_mark(path: &Path, bytes: &[u8], format: &str) -> Result<(), Failure> {
    if bytes.starts_with("\u{feff}".as_bytes()) {
        return Err(Failure::client_file(format!(
            "{} is not valid {format}: it starts with a byte order mark (U+FEFF), which \
             callgate init does not read; save it without one",
            path.display()
        )));
    }
    Ok(())
}

/// The object at `keys` inside `json`.
fn object_at<'a>(json: &'a Value, keys: &[String]) -> Option<&'a Map<String, Value>> {
    keys.iter()
        .try_fold(json, |value, key| value.get(key))
        .and_then(Value::as_object)
}

/// How one client is wired (DX-005, `callgate doctor`).
pub(crate) struct Wiring {
    /// The client, as people know it: `Claude Code` or `Cursor`.
    pub(crate) client: &'static str,
    /// The client as `--client` names it.
    pub(crate) flag: &'static str,
    /// Its config files that point at callgate.
    pub(crate) wired: Vec<PathBuf>,
    /// The callgate entries that name their config (#178), with their files:
    /// `(client file, config)`. An entry without `--config` finds its config
    /// by discovery, so it names none.
    pub(crate) named: Vec<(PathBuf, String)>,
    /// Its servers that do not go through callgate, with their files.
    pub(crate) unwired: Vec<(PathBuf, String)>,
    /// Files it has that cannot be read, and why.
    pub(crate) unreadable: Vec<(PathBuf, String)>,
}

/// How Claude Code and Cursor are wired, as `init` would read them from
/// `home` and `project`: which of their MCP configs point at callgate,
/// and which servers they still run themselves.
pub(crate) fn wiring(home: &Path, project: &Path) -> Vec<Wiring> {
    [Client::ClaudeCode, Client::Cursor]
        .into_iter()
        .map(|client| {
            let mut found = Wiring {
                client: client.label(),
                flag: client.flag(),
                wired: Vec::new(),
                named: Vec::new(),
                unwired: Vec::new(),
                unreadable: Vec::new(),
            };
            for Source { path, places, .. } in
                paths::sources(client, &paths::Dirs::new(home, project))
            {
                let json = match read_client_file(&path) {
                    Ok(Some((_, json))) => json,
                    Ok(None) => continue,
                    Err(failure) => {
                        found.unreadable.push((path, failure.message));
                        continue;
                    }
                };
                let mut points_at_callgate = false;
                for (keys, _) in places {
                    let Some(map) = object_at(&json, &keys) else {
                        continue;
                    };
                    for (name, entry) in map {
                        match callgate_entry(entry) {
                            Some(config) => {
                                points_at_callgate = true;
                                if let Some(config) = config {
                                    found.named.push((path.clone(), config.to_owned()));
                                }
                            }
                            None => found.unwired.push((path.clone(), name.clone())),
                        }
                    }
                }
                if points_at_callgate {
                    found.wired.push(path);
                }
            }
            found
        })
        .collect()
}

/// The home directory, as `init` finds it.
pub(crate) fn home() -> Option<PathBuf> {
    home_dir()
}

/// Whether `entry` is one `init` writes: this callgate, `serve --stdio
/// --config <file>` (#178), or `serve --stdio` as an earlier `init` wrote it.
fn is_callgate_entry(entry: &Value) -> bool {
    callgate_entry(entry).is_some()
}

/// Whether goose's `entry` is one `init` writes: callgate's own, by its
/// `cmd` and `args` (8114147416).
fn is_goose_callgate_entry(entry: &Value) -> bool {
    is_callgate_entry(&json!({ "command": entry.get("cmd"), "args": entry.get("args") }))
}

/// `entry` as one `init` writes: `Some` with the config it names
/// (`serve --stdio --config <file>`, #178), or `Some(None)` for one an
/// earlier `init` wrote without `--config`; `None` for any other entry.
fn callgate_entry(entry: &Value) -> Option<Option<&str>> {
    let command = entry.get("command").and_then(Value::as_str)?;
    // The last part of the path, with `/` or `\` (a config written on Windows).
    let file = command.rsplit(['/', '\\']).next().unwrap_or(command);
    if !(file == "callgate" || file.eq_ignore_ascii_case("callgate.exe")) {
        return None;
    }
    let args: Vec<&str> = entry
        .get("args")
        .and_then(Value::as_array)
        .and_then(|args| args.iter().map(Value::as_str).collect())?;
    match args.as_slice() {
        ["serve", "--stdio"] => Some(None),
        ["serve", "--stdio", "--config", config] if !config.is_empty() => Some(Some(config)),
        _ => None,
    }
}

/// `${VAR}` and `${VAR:-default}` in `text` replaced from the environment
/// (`lookup`), as Claude Code does, on its own: as one field of a file of
/// its own. An unset variable without a default stops the import.
#[cfg(test)]
fn expand_with(
    text: &str,
    server: &str,
    what: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String, Failure> {
    expand_within(text, server, what, lookup, &fields::Expansion::new(None))
}

/// [`expand_into`] a new string: the `what` of `server`, expanded, counted
/// against `expansion`.
fn expand_within(
    text: &str,
    server: &str,
    what: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    expansion: &fields::Expansion<'_>,
) -> Result<String, Failure> {
    let mut out = String::new();
    expand_into(&mut out, text, server, what, lookup, expansion)?;
    Ok(out)
}

/// `${VAR}` and `${VAR:-default}` in `text` replaced from the environment
/// (`lookup`), as Claude Code does, onto `out`. Each piece goes through
/// `expansion`, which refuses one that takes `out` past the field's bound
/// or the file's text past its own, before it is added: so the text never
/// grows past either. An unset variable without a default stops the
/// import.
fn expand_into(
    out: &mut String,
    text: &str,
    server: &str,
    what: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    expansion: &fields::Expansion<'_>,
) -> Result<(), Failure> {
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        expansion.push(out, &rest[..start], server, what)?;
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            return expansion.push(out, &rest[start..], server, what);
        };
        let inner = &after[..end];
        let (variable, default) = match inner.split_once(":-") {
            Some((variable, default)) => (variable, Some(default)),
            None => (inner, None),
        };
        if !is_env_name(variable) {
            expansion.push(out, &rest[start..start + 2 + end + 1], server, what)?;
        } else {
            match lookup(variable).filter(|value| !value.is_empty()) {
                Some(value) => expansion.push(out, &value, server, what)?,
                None => match default {
                    Some(default) => expansion.push(out, default, server, what)?,
                    None => {
                        return Err(Failure::server(format!(
                            "server `{server}` refers to the variable `{variable}` in its {what}, \
                             which is not set; set it and run `callgate init` again"
                        )));
                    }
                },
            }
        }
        rest = &after[end + 1..];
    }
    expansion.push(out, rest, server, what)
}

fn is_env_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A string field of a server entry, bounded.
fn string<'a>(
    entry: &'a Map<String, Value>,
    key: &str,
    server: &str,
) -> Result<Option<&'a str>, Failure> {
    match entry.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.len() <= MAX_TEXT => Ok(Some(text)),
        Some(Value::String(_)) => Err(Failure::server(format!(
            "`{key}` of server `{server}` is longer than 64 KiB"
        ))),
        Some(_) => Err(Failure::server(format!(
            "`{key}` of server `{server}` is not a string"
        ))),
    }
}

/// An object of string values (`env`, `headers`), bounded.
fn string_map<'a>(
    entry: &'a Map<String, Value>,
    key: &str,
    server: &str,
) -> Result<Vec<(&'a str, &'a str)>, Failure> {
    match entry.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(map)) if map.len() <= 256 => map
            .iter()
            .map(|(name, value)| match value {
                Value::String(text) if text.len() <= MAX_TEXT => Ok((name.as_str(), text.as_str())),
                _ => Err(Failure::server(format!(
                    "`{key}.{name}` of server `{server}` is not a string of at most 64 KiB"
                ))),
            })
            .collect(),
        Some(_) => Err(Failure::server(format!(
            "`{key}` of server `{server}` is not an object of at most 256 strings"
        ))),
    }
}

/// What the client files hold.
struct Clients {
    /// The files with servers to import.
    files: Vec<ClientFile>,
    servers: Vec<Server>,
    skipped: Vec<Skipped>,
    /// What reading found to say: a field not imported, a file not read.
    warnings: Vec<String>,
    /// Every file looked at, for "nothing to import".
    looked_at: Vec<PathBuf>,
}

/// The servers of every client file, and the files they came from. A file
/// that several chosen clients read (`.mcp.json`, the Copilot file) is read
/// once.
fn read_clients(options: &Options, home: &Path, project: &Path) -> Result<Clients, Failure> {
    let chosen: Vec<Client> = match options.client {
        Some(client) => vec![client],
        None => Client::ALL.to_vec(),
    };
    let dirs = paths::Dirs::new(home, project);
    let lookup = |name: &str| std::env::var(name).ok();
    let mut sources: Vec<Source> = Vec::new();
    let mut seen = BTreeSet::new();
    for client in &chosen {
        for source in paths::sources(*client, &dirs) {
            if seen.insert(fs::canonicalize(&source.path).unwrap_or_else(|_| source.path.clone())) {
                sources.push(source);
            }
        }
    }
    let mut clients = Clients {
        files: Vec::new(),
        servers: Vec::new(),
        skipped: Vec::new(),
        warnings: Vec::new(),
        looked_at: Vec::new(),
    };
    let mut names = Names::default();
    let mut secret_names = Names::default();
    // goose's file, and the ids `init` takes out of it, for the warnings
    // about its other layers.
    let mut goose_user: Option<(PathBuf, BTreeSet<String>)> = None;
    for source in sources {
        clients.looked_at.push(source.path.clone());
        let Some(bytes) = read_bytes(&source.path)? else {
            continue;
        };
        let loaded = formats::load(&source.path, source.format, &bytes)?;
        let mut cuts = Vec::new();
        // The text the other clients' variables expand to over this file,
        // every section of it (`~/.claude.json` has a user one and a local
        // one): each field within its bound, the file within a client
        // file's, counted as it is built.
        let expansion = fields::Expansion::new(Some(&source.path));
        // The file whose values are held as secrets from now on, for the
        // refusal of the run's count.
        secret_names.reading(&source.path);
        for (keys, scope) in &source.places {
            let map = match value_at(&loaded.json, keys) {
                None | Some(Value::Null) => continue,
                Some(Value::Object(map)) => map,
                // Ruling 1 of 8111972963.
                Some(_) => {
                    return Err(Failure::client_file(format!(
                        "{}: `{}` is not an object of servers, so callgate init cannot read its \
                         servers; fix it or remove it",
                        source.path.display(),
                        keys.join(".")
                    )));
                }
            };
            if map.len() > MAX_SERVERS {
                return Err(Failure::client_file(format!(
                    "{} has more than {MAX_SERVERS} servers",
                    source.path.display()
                )));
            }
            let goose = source.dialect == Dialect::Goose;
            // How the file turns a server off, for the messages.
            let off = if goose {
                "`enabled: false`"
            } else {
                "`enabled = false`"
            };
            let mut removed = BTreeSet::new();
            let mut any = false;
            // A disabled server named as `init` names its entry, or that is
            // callgate's own under any name: its name, and whether it is
            // callgate's own (8158499372).
            let mut disabled_entry = None;
            // An entry `init` leaves as it is under the id it writes its own
            // under: what that entry is (the architect's read of #718, items
            // 3 and 6).
            let mut left_entry = None;
            // The text goose's references fill over this file (8174381135,
            // point 2).
            let mut filled = fields::Filled::new(&source.path);
            for (original, entry) in map {
                let own = if goose {
                    is_goose_callgate_entry(entry)
                } else {
                    is_callgate_entry(entry)
                };
                let disabled = match source.dialect {
                    Dialect::Codex => fields::codex_disabled(original, entry)?,
                    // goose's `type` and `enabled`, as goose reads them
                    // (8166093952, addition 3).
                    Dialect::Goose => match fields::goose_state(original, entry)? {
                        fields::GooseState::Left { what, warning } => {
                            if original == formats::ENTRY && left_entry.is_none() {
                                left_entry = Some(what);
                            }
                            clients.warnings.extend(warning);
                            continue;
                        }
                        fields::GooseState::Disabled => true,
                        fields::GooseState::On => false,
                    },
                    _ => false,
                };
                if disabled {
                    if (own || original == formats::ENTRY) && disabled_entry.is_none() {
                        disabled_entry = Some((original.clone(), own));
                    }
                    clients.skipped.push(Skipped {
                        name: original.clone(),
                        client: source.readers[0].flag(),
                        path: source.path.clone(),
                        reason: if goose {
                            "disabled in goose (`enabled: false`), so it is neither imported \
                             nor removed"
                        } else {
                            "disabled in Codex (`enabled = false`), so it is neither imported \
                             nor removed"
                        },
                    });
                    continue;
                }
                // callgate's own entry, from an earlier `init`: not imported,
                // and replaced by the new one.
                if own {
                    removed.insert(original.clone());
                    continue;
                }
                let name = names.claim(&server_name(original));
                let secrets = &mut secret_names;
                let read = match source.dialect {
                    Dialect::Claude => fields::Read {
                        transport: transport_with_lookup(
                            original, &name, entry, secrets, &lookup, &expansion,
                        )?,
                        warnings: Vec::new(),
                    },
                    Dialect::Vscode { workspace } => {
                        let variables = fields::Vscode {
                            workspace: workspace.then(|| dirs.project.clone()),
                            home: dirs.home.clone(),
                            lookup: &lookup,
                        };
                        let variables = fields::InFile {
                            variables: &variables,
                            expansion: &expansion,
                        };
                        fields::vscode(original, &name, entry, secrets, &variables)?
                    }
                    Dialect::Copilot => {
                        let variables = fields::InFile {
                            variables: &fields::Copilot(&lookup),
                            expansion: &expansion,
                        };
                        fields::copilot(original, &name, entry, secrets, &variables)?
                    }
                    Dialect::Codex => {
                        fields::codex(original, &name, entry, secrets, &lookup, &expansion)?
                    }
                    Dialect::Goose => fields::goose(original, &name, entry, secrets, &mut filled)?,
                };
                clients.warnings.extend(read.warnings);
                any = true;
                removed.insert(original.clone());
                clients.servers.push(Server {
                    file: clients.files.len(),
                    scope,
                    original: original.clone(),
                    name,
                    transport: read.transport,
                });
            }
            // `init` would put its entry next to one it leaves as it is: say
            // so, rather than leave it to the re-read's refusal (the
            // architect's read of #718, item 3).
            if any && let Some(what) = left_entry {
                return Err(Failure::client_file(format!(
                    "{}: server `{}` is {what}, which callgate init leaves as it is, and callgate \
                     init writes its own entry under that id, so it left the file as it is; give \
                     that entry another id, or remove it, and run callgate init again",
                    source.path.display(),
                    formats::ENTRY
                )));
            }
            // `init` would put its entry next to the disabled one, which it
            // neither turns on nor removes (second read of #678, finding 1;
            // 8158499372).
            if any && let Some((name, own)) = disabled_entry {
                let why = if own {
                    format!(
                        "is callgate's own entry from an earlier `callgate init`, disabled \
                         ({off}), and callgate init does not add a second one"
                    )
                } else {
                    format!(
                        "is disabled ({off}), and callgate init writes its entry under that name"
                    )
                };
                return Err(Failure::client_file(format!(
                    "{}: server `{name}` {why}, so it left the file as it is; remove that entry, \
                     or turn it on, and run callgate init again",
                    source.path.display()
                )));
            }
            if any {
                if goose {
                    goose_user = Some((source.path.clone(), removed.clone()));
                }
                cuts.push(Cut {
                    keys: keys.clone(),
                    scope,
                    removed,
                });
            }
        }
        if !cuts.is_empty() {
            clients.files.push(ClientFile {
                source,
                bytes,
                loaded,
                cuts,
            });
        }
    }
    // Files no client of `init` reads, whose servers would be lost from
    // view (8109468138, answer 4; 8112692341, notes 1 and 2).
    if chosen.contains(&Client::Vscode) {
        let settings = paths::vscode_settings(&dirs);
        if let Some(warning) = formats::unread_servers(
            &settings,
            Format::Jsonc,
            &["mcp", "servers"],
            "VS Code reads servers from an `mcp.json` file now, and callgate init does not import them from settings",
        ) {
            clients.warnings.push(warning);
        }
        let github = paths::github_mcp_json(&dirs);
        if let Some(warning) = formats::unread_servers(
            &github,
            Format::Jsonc,
            &["mcpServers"],
            "VS Code does not read that file, so callgate init does not import them",
        ) {
            clients.warnings.push(warning);
        }
    }
    if chosen.contains(&Client::Goose) {
        clients
            .warnings
            .extend(goose_layer_warnings(&dirs, goose_user.as_ref()));
    }
    if chosen.contains(&Client::Codex) {
        for file in paths::codex_profiles(&dirs) {
            if let Some(warning) = formats::unread_servers(
                &file,
                Format::Toml,
                &[callgate::client_files::TOML_SERVERS],
                "Codex lays that file over config.toml only for `codex --profile`, and callgate init does not import from it",
            ) {
                clients.warnings.push(warning);
            }
        }
    }
    Ok(clients)
}

/// The warnings about goose's other layers (8113532998, ruling 4): its
/// system file, and each file of `GOOSE_ADDITIONAL_CONFIG_FILES`. goose
/// merges them under its user file, entry by entry and field by field, and
/// `init` neither imports from them nor changes them: one warning for each
/// layer with extensions, with their count, naming each id that `init`
/// takes out of the user file (`user`, with the ids it takes out), and
/// `callgate`, since goose would lay that layer's entry over the one `init`
/// writes. A layer that cannot be read, or is past the bounds, is one
/// warning with the reason; one with no extensions, none.
fn goose_layer_warnings(
    dirs: &paths::Dirs,
    user: Option<&(PathBuf, BTreeSet<String>)>,
) -> Vec<String> {
    let var = |name: &str| std::env::var_os(name);
    let user_file = dirs.goose.join("config.yaml");
    let user_file = fs::canonicalize(&user_file).unwrap_or(user_file);
    let system = callgate::client_files::test_goose_system_config()
        .or_else(|| paths::goose_system_file(paths::Os::this(), &var));
    let mut warnings = Vec::new();
    let mut seen = BTreeSet::new();
    for layer in system
        .into_iter()
        .chain(paths::goose_additional_files(&var))
    {
        let real = fs::canonicalize(&layer).unwrap_or_else(|_| layer.clone());
        if real == user_file || !seen.insert(real) {
            continue;
        }
        let shown = layer.display();
        let ids = match formats::goose_layer_ids(&layer) {
            Ok(None) => continue,
            Ok(Some(ids)) if ids.is_empty() => continue,
            Ok(Some(ids)) => ids,
            Err(reason) => {
                warnings.push(format!(
                    "goose also reads {shown}, which callgate init could not read ({reason}); \
                     the servers in it are not imported, and the file is left as it is"
                ));
                continue;
            }
        };
        let mut warning = format!(
            "goose also reads {shown}, which has {} extension(s); callgate init does not import \
             them and leaves the file as it is",
            ids.len()
        );
        let named: Vec<String> = ids
            .iter()
            .filter(|id| {
                user.is_some_and(|(_, taken)| taken.contains(*id) || *id == formats::ENTRY)
            })
            .map(|id| format!("`{id}`"))
            .collect();
        if let Some((file, _)) = user
            && !named.is_empty()
        {
            let _ = write!(
                warning,
                ". With the entries callgate init takes out of {}, goose would still find {} in \
                 that file, and lay it over what callgate init writes, and may run it outside \
                 callgate; remove it there, or move it into callgate.toml by hand",
                file.display(),
                named.join(", ")
            );
        }
        warnings.push(warning);
    }
    warnings
}

/// One server entry as Claude Code, Cursor and Claude Desktop write it,
/// checked, with its secrets named, reading this process's environment.
#[cfg(test)]
fn transport(
    original: &str,
    name: &str,
    entry: &Value,
    secrets: &mut Names,
) -> Result<Transport, Failure> {
    transport_with_lookup(
        original,
        name,
        entry,
        secrets,
        &|name| std::env::var(name).ok(),
        &fields::Expansion::new(None),
    )
}

/// One server entry as Claude Code, Cursor and Claude Desktop write it,
/// checked, with its secrets named, with `lookup` for the environment.
fn transport_with_lookup(
    original: &str,
    name: &str,
    entry: &Value,
    secrets: &mut Names,
    lookup: fields::Lookup<'_>,
    expansion: &fields::Expansion<'_>,
) -> Result<Transport, Failure> {
    fields::transport_with(
        original,
        name,
        entry,
        secrets,
        &fields::InFile {
            variables: &fields::Claude(lookup),
            expansion,
        },
        fields::Types { local: false },
    )
}

/// Headers that callgate or the MCP transport sets itself, as `callgate
/// check` refuses them (#17), in lower case.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "mcp-session-id",
    "mcp-protocol-version",
    "origin",
];

/// An HTTP header name: a non-empty token (RFC 9110, section 5.6.2).
fn is_http_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
}

/// The token of `Bearer <token>`.
fn bearer_token(value: &str) -> Option<String> {
    let (scheme, token) = value.trim().split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty())
        .then(|| token.trim().to_owned())
}

/// Names already used, compared without case, so `a` and `A` do not both appear;
/// for secrets, also the values `init` holds from the client file being read.
#[derive(Default)]
struct Names {
    used: BTreeSet<String>,
    /// For a stem and a number of digits, the number the next try with
    /// them takes: a try is the stem a suffix of so many digits cuts a base
    /// to, and the suffix, so bases that share a stem share their numbers,
    /// and a claim takes a few tries however many names share either
    /// (CON-002).
    next: BTreeMap<(String, usize), usize>,
    /// The candidates tried, for the rows that count them.
    tries: u64,
    /// The client file being read, for a refusal of the values held as
    /// secrets.
    file: Option<PathBuf>,
    /// The bytes of the values held as secrets in this run, every file's
    /// (CON-002).
    held: u64,
}

impl Names {
    /// `base`, or `base-2`, `base-3` and so on, whichever is free, each
    /// stem cut so the name is at most [`MAX_NAME`]. A base not in use is
    /// taken in one try; past it, the tries go on from the number kept for
    /// the cut stem and the suffix's number of digits.
    fn claim(&mut self, base: &str) -> String {
        self.tries += 1;
        if self.used.insert(base.to_lowercase()) {
            return base.to_owned();
        }
        let mut digits = 1;
        loop {
            let mut stem = base.to_owned();
            stem.truncate(MAX_NAME - 1 - digits);
            let key = (stem.to_lowercase(), digits);
            let first = if digits == 1 {
                2
            } else {
                10usize.pow(digits as u32 - 1)
            };
            let mut n = self.next.get(&key).copied().unwrap_or(first);
            while n < 10usize.pow(digits as u32) {
                self.tries += 1;
                let candidate = format!("{stem}-{n}");
                n += 1;
                if self.used.insert(candidate.to_lowercase()) {
                    self.next.insert(key, n);
                    return candidate;
                }
            }
            self.next.insert(key, n);
            digits += 1;
        }
    }

    /// The client file whose values are read from now on.
    fn reading(&mut self, file: &Path) {
        self.file = Some(file.to_path_buf());
    }

    /// Counts `value`, one more value `init` holds as a secret, against
    /// [`MAX_HELD`], what it holds in the whole run: past it, the refusal
    /// names the file being read and no value, before the value is held.
    fn hold(&mut self, value: &str) -> Result<(), Failure> {
        self.held = self
            .held
            .saturating_add(u64::try_from(value.len()).unwrap_or(u64::MAX));
        if self.held > MAX_HELD {
            let at = self
                .file
                .as_ref()
                .map(|file| format!(" (reading {})", file.display()))
                .unwrap_or_default();
            return Err(Failure::client_file(format!(
                "the values callgate init would keep as secrets come to more than 1 MiB in all{at}, \
                 so callgate init changed nothing"
            )));
        }
        Ok(())
    }
}

/// `original` under the server-name rule: letters, digits, `_` and `-`, and
/// never `__`, which passthrough mode puts between a server and its tool
/// (#74), so a run of `_` becomes one.
fn server_name(original: &str) -> String {
    let mut name = String::new();
    for c in original.chars() {
        if c == '_' && name.ends_with('_') {
            continue;
        }
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            name.push(c);
        } else if !name.ends_with('-') {
            name.push('-');
        }
    }
    let name = name.trim_matches('-');
    let mut name = if name.is_empty() { "server" } else { name }.to_owned();
    name.truncate(MAX_NAME);
    name
}

/// `<server>-<key>`, in lower case with `_` as `-`, under the secret-name rule.
fn secret_base(server: &str, key: &str) -> String {
    let mut name = String::new();
    for c in format!("{server}-{key}").to_lowercase().chars() {
        let c = if c == '_' { '-' } else { c };
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' {
            name.push(c);
        } else if !name.ends_with('-') && !name.is_empty() {
            name.push('-');
        }
    }
    let mut name = name.trim_end_matches('-').to_owned();
    if name.is_empty() {
        name = "secret".to_owned();
    }
    name.truncate(MAX_NAME);
    name
}

// --- the import ----------------------------------------------------------------------

fn import(options: &Options, report: &mut Report) -> Result<(), Failure> {
    report.set("dry_run", json!(options.dry_run));
    let home = home_dir()
        .ok_or_else(|| Failure::io("the home directory is not known (HOME is not set)"))?;
    let project = std::env::current_dir()
        .map_err(|error| Failure::io(format!("cannot read the current directory: {error}")))?;
    let Clients {
        files,
        servers,
        skipped,
        warnings,
        looked_at,
    } = read_clients(options, &home, &project)?;
    for warning in warnings {
        report.warn(warning);
    }
    if servers.is_empty() {
        // Skipped servers are listed, with their reasons, as in a plan
        // (second read of #678, finding 2).
        print_skipped(&skipped, report);
        // The files name their clients; the message names none (#17).
        let mut message = if skipped.is_empty() {
            "nothing to import: no server outside callgate in "
        } else {
            "nothing to import: no server outside callgate that can be imported in "
        }
        .to_owned();
        message.push_str(
            &looked_at
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
        );
        if !skipped.is_empty() {
            message.push_str("; skipped: ");
            message.push_str(
                &skipped
                    .iter()
                    .map(|skip| format!("`{}`", skip.name))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
        return Err(Failure::new(codes::NOTHING_TO_IMPORT, message));
    }
    let config_path = options
        .config
        .clone()
        .unwrap_or_else(|| project.join("callgate.toml"));
    let secrets: Vec<&Setting> = servers
        .iter()
        .flat_map(|server| server.settings())
        .filter(|setting| matches!(setting, Setting::Secret { .. }))
        .collect();
    let inputs: Vec<(&SecretName, String)> = servers
        .iter()
        .flat_map(|server| server.settings())
        .filter_map(|setting| match setting {
            Setting::Missing { name, from } => Some((name, from.note())),
            _ => None,
        })
        .collect();
    let config_text = render_config(&files, &servers, options.store);

    report.set("config", json!(config_path.display().to_string()));
    report.set(
        "secrets",
        json!({
            "store": options.store.backend(),
            "names": secrets.iter().filter_map(|setting| match setting {
                Setting::Secret { name, .. } => Some(name.to_string()),
                _ => None,
            }).collect::<Vec<_>>(),
            "stored": false,
        }),
    );
    if !inputs.is_empty()
        && let Some(Value::Object(section)) = report.document.get_mut("secrets")
    {
        section.insert(
            "inputs".into(),
            json!(
                inputs
                    .iter()
                    .map(|(name, _)| name.to_string())
                    .collect::<Vec<_>>()
            ),
        );
    }
    print_plan(&files, &servers, &skipped, report);
    for server in &servers {
        if let Transport::Http {
            legacy_sse: true, ..
        } = server.transport
        {
            report.warn(format!(
                "server `{}` uses legacy SSE, which callgate does not support; it is imported \
                 as Streamable HTTP and connects only if the server also speaks that",
                server.name
            ));
        }
    }
    // The config is loaded and every client file's edit worked out and
    // checked now, so a config that does not load (#679) or a file `init`
    // cannot edit exactly stops it before it creates, stores or writes
    // anything, and the dry run stops the same way (second read of #678,
    // finding 1).
    let loaded_config = load_rendered(&files, &servers, options.store, &config_path, &config_text)?;
    let planned_config = entry_config(&config_path)?;
    let rewirings = plan_rewiring(&files, &planned_config)?;
    // The two checks that only read, before the dry run's branch too
    // (8161570990). The config is still created new, so a file that appears
    // meanwhile is not replaced.
    if config_path.exists() {
        return Err(Failure::new(
            codes::CONFIG_EXISTS,
            format!(
                "{} exists; callgate init writes a new config and never merges into one; move \
                 it away or pass --config <another file>",
                config_path.display()
            ),
        ));
    }
    check_secrets(
        options.store,
        &config_path,
        &config_text,
        &secrets,
        &inputs,
        &again(options),
    )?;
    if options.dry_run {
        if !secrets.is_empty() {
            report.line(format_args!(
                "would store {} secret(s) in the `{}` store: {}",
                secrets.len(),
                options.store.backend(),
                secret_names(&secrets)
            ));
        }
        if let Some(dir) = missing_directories(&config_path).last() {
            report.line(format_args!("would create: {}", dir.display()));
        }
        report.line(format_args!("would write: {}", config_path.display()));
        report.line(format_args!(
            "would write: {}",
            lock_path(&config_path).display()
        ));
        if !inputs.is_empty() {
            report.line(format_args!(
                "needs {} secret(s) the store must already hold (VS Code inputs or goose's \
                 `env_keys`): {}",
                inputs.len(),
                inputs
                    .iter()
                    .map(|(name, _)| name.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        for file in &files {
            report.line(format_args!(
                "would change: {} ({}after a backup)",
                file.source.path.display(),
                readers_note(&file.source)
            ));
            report.push(
                "files",
                json!({
                    "file": file.source.path.display().to_string(),
                    "clients": reader_flags(&file.source),
                    "backup": null,
                }),
            );
        }
        return Ok(());
    }

    // Removed again if the config is not written (#183).
    let directories = NewDirectories::create(&config_path)?;
    let entry_config = entry_config(&config_path)?;
    // The same edits, unless the directories just created resolve the
    // config's path to another name than the one planned with.
    let rewirings = if entry_config == planned_config {
        rewirings
    } else {
        plan_rewiring(&files, &entry_config)?
    };
    let stored = store_secrets(options.store, &config_text, &secrets)?;
    if let Err(error) = write_new(&config_path, config_text.as_bytes(), None) {
        forget(&stored);
        return Err(Failure::io(format!(
            "cannot write {}: {error}",
            config_path.display()
        )));
    }
    if let Some(dir) = directories.keep() {
        report.line(format_args!("created: {}", dir.display()));
    }
    report.line(format_args!("wrote: {}", config_path.display()));
    if !secrets.is_empty() {
        let verb = if options.store == Store::Keychain {
            "stored"
        } else {
            "uses"
        };
        report.line(format_args!(
            "{verb} {} secret(s) in the `{}` store: {}",
            secrets.len(),
            options.store.backend(),
            secret_names(&secrets)
        ));
        if let Some(Value::Object(section)) = report.document.get_mut("secrets") {
            section.insert("stored".into(), json!(options.store == Store::Keychain));
        }
    }
    write_first_lock(&config_path, loaded_config, report);
    rewire(&files, &rewirings, report)
}

/// The config `init` would write (`config_text`, at `config_path`), loaded
/// before anything is written (#679). One that does not load stops `init`:
/// `invalid_server`, naming the server and its client file, when a config
/// with that server alone does not load either; otherwise `config_invalid`.
fn load_rendered(
    files: &[ClientFile],
    servers: &[Server],
    store: Store,
    config_path: &Path,
    config_text: &str,
) -> Result<callgate::config::Loaded, Failure> {
    let problems = match callgate::config::load(config_path, config_text.as_bytes()) {
        Ok(loaded) => return Ok(loaded),
        Err(problems) => problems,
    };
    let first = |problems: &[callgate::config::Diagnostic]| {
        problems.first().map_or_else(
            || "it is not valid".to_owned(),
            |problem| problem.message.clone(),
        )
    };
    for server in servers {
        let alone = render_config(files, std::slice::from_ref(server), store);
        if let Err(found) = callgate::config::load(config_path, alone.as_bytes()) {
            return Err(Failure::server(format!(
                "server `{}` in {} cannot be imported as it is: {}",
                server.original,
                files[server.file].source.path.display(),
                first(&found)
            )));
        }
    }
    Err(Failure::new(
        codes::CONFIG_INVALID,
        format!(
            "the config callgate init would write to {} does not load: {}",
            config_path.display(),
            first(&problems)
        ),
    ))
}

/// `callgate.lock`, next to the config at `config`.
fn lock_path(config: &Path) -> PathBuf {
    config
        .parent()
        .unwrap_or(Path::new(""))
        .join(callgate::lock::LOCK_FILE)
}

/// The first `callgate.lock` (CON-004, ruling 1 on #224): every imported
/// server is listed once and its tools pinned as listed, so what was set up
/// is what is offered. A server that cannot list is named, and its tools
/// stay quarantined until `callgate tools accept`. A lock already there is
/// kept: `init` never replaces pins. `loaded` is the config as written,
/// loaded before anything was ([`load_rendered`]).
fn write_first_lock(config_path: &Path, loaded: callgate::config::Loaded, report: &mut Report) {
    let path = lock_path(config_path);
    if path.exists() {
        report.warn(format!(
            "{} exists and is kept; check it with `callgate tools diff`",
            path.display()
        ));
        return;
    }
    let first = match crate::runtime::multi_thread() {
        Ok(runtime) => {
            let first = runtime.block_on(callgate::tools::first_lock(loaded));
            runtime.shutdown_background();
            first
        }
        Err(error) => {
            report.warn(format!(
                "no {} written: cannot start a runtime: {error}",
                path.display()
            ));
            return;
        }
    };
    if let Err(error) = write_new(&path, first.lock.text().as_bytes(), None) {
        report.warn(format!("cannot write {}: {error}", path.display()));
        return;
    }
    report.line(format_args!(
        "wrote: {} (pins {} tool(s))",
        path.display(),
        first.lock.tools().len()
    ));
    for (server, error) in &first.failed {
        report.warn(format!(
            "server `{server}` did not list its tools, so none is pinned: {error}; once it \
             starts, run `callgate tools list`, review with `callgate tools diff`, and pin with \
             `callgate tools accept`"
        ));
    }
    for tool in &first.held {
        report.warn(format!(
            "`{tool}` is not pinned: its definition holds a secret's value, which \
             callgate.lock must not keep"
        ));
    }
}

/// The config file as the client entry names it (#178): its canonical
/// path, once written. A client starts callgate in whatever directory it
/// runs in, so the entry never depends on one. Directories `init` has yet
/// to create ([`missing_directories`]) are named under the canonical path
/// of the one they go in.
fn entry_config(path: &Path) -> Result<String, Failure> {
    let shown = path.display();
    let Some(name) = path.file_name() else {
        return Err(Failure::io(format!("{shown} does not name a file")));
    };
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let missing = missing_directories(path);
    let existing = match missing.first().and_then(|first| first.parent()) {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        Some(_) => Path::new("."),
        None => directory,
    };
    let existing = fs::canonicalize(existing)
        .map_err(|error| Failure::io(format!("cannot write {shown}: {error}")))?;
    if !existing.is_dir() {
        return Err(Failure::io(format!(
            "cannot write {shown}: {} is not a directory",
            existing.display()
        )));
    }
    let mut canonical = existing;
    if let Some(first) = missing.first() {
        let base = first.parent().unwrap_or(Path::new(""));
        canonical.push(directory.strip_prefix(base).unwrap_or(directory));
    }
    let canonical = canonical.join(name);
    canonical.to_str().map(str::to_owned).ok_or_else(|| {
        Failure::io(format!(
            "{} is not valid UTF-8, so a client config cannot name it; pass --config <another file>",
            canonical.display()
        ))
    })
}

/// The directories above `file` that do not exist yet, outermost first.
fn missing_directories(file: &Path) -> Vec<PathBuf> {
    let mut missing = Vec::new();
    let mut dir = file.parent();
    while let Some(next) = dir.filter(|dir| !dir.as_os_str().is_empty()) {
        if fs::symlink_metadata(next).is_ok() {
            break;
        }
        missing.push(next.to_owned());
        dir = next.parent();
    }
    missing.reverse();
    missing
}

/// The directories `init` created for the config (#183): readable only by
/// the user on Unix, as the user config directory is. They are removed again
/// when dropped, unless [`keep`](Self::keep) was called, so an `init` that
/// stops leaves none behind; only an empty directory is removed.
struct NewDirectories(Vec<PathBuf>);

impl NewDirectories {
    /// Creates each directory above `file` that does not exist yet.
    fn create(file: &Path) -> Result<Self, Failure> {
        let mut created = NewDirectories(Vec::new());
        for dir in missing_directories(file) {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            match builder.create(&dir) {
                Ok(()) => created.0.push(dir),
                // Another program made it meanwhile.
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => {}
                Err(error) => {
                    return Err(Failure::io(format!(
                        "cannot create the directory {}: {error}",
                        dir.display()
                    )));
                }
            }
        }
        Ok(created)
    }

    /// Keeps the directories; the innermost one, if any were created.
    fn keep(mut self) -> Option<PathBuf> {
        std::mem::take(&mut self.0).pop()
    }
}

impl Drop for NewDirectories {
    fn drop(&mut self) {
        for dir in self.0.iter().rev() {
            let _ = fs::remove_dir(dir);
        }
    }
}

impl Server {
    fn settings(&self) -> Vec<&Setting> {
        match &self.transport {
            Transport::Stdio { env, .. } => env.iter().map(|(_, setting)| setting).collect(),
            Transport::Http { auth, headers, .. } => auth
                .iter()
                .chain(headers.iter().map(|(_, setting)| setting))
                .collect(),
        }
    }
}

fn secret_names(secrets: &[&Setting]) -> String {
    secrets
        .iter()
        .filter_map(|setting| match setting {
            Setting::Secret { name, .. } => Some(name.to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// "read by A and B; " for a file more than one program reads (8111388586),
/// for the line that names it; nothing for a file one client reads.
fn readers_note(source: &Source) -> String {
    if source.readers.len() > 1 {
        format!("read by {}; ", source.reader_labels())
    } else {
        String::new()
    }
}

/// The programs that read `source`, as `--json` names them.
fn reader_flags(source: &Source) -> Vec<&'static str> {
    source.readers.iter().map(|reader| reader.flag()).collect()
}

/// Per file and scope, each server with its transport, and which of its
/// values became secrets and which stayed literal, by name only (#17); then
/// the servers skipped, and why.
fn print_plan(files: &[ClientFile], servers: &[Server], skipped: &[Skipped], report: &mut Report) {
    for (index, file) in files.iter().enumerate() {
        let source = &file.source;
        for cut in &file.cuts {
            let scope = cut.scope;
            report.line(format_args!(
                "{} ({scope}), {}:",
                source.reader_labels(),
                source.path.display()
            ));
            for server in servers
                .iter()
                .filter(|s| s.file == index && s.scope == scope)
            {
                let (transport, settings): (&str, Vec<(&str, &Setting)>) = match &server.transport {
                    Transport::Stdio { env, .. } => (
                        "stdio",
                        env.iter()
                            .map(|(key, setting)| (key.as_str(), setting))
                            .collect(),
                    ),
                    Transport::Http { auth, headers, .. } => (
                        "http",
                        auth.iter()
                            .map(|setting| ("Authorization (bearer, as auth)", setting))
                            .chain(
                                headers
                                    .iter()
                                    .map(|(name, setting)| (name.as_str(), setting)),
                            )
                            .collect(),
                    ),
                };
                let mut line = format!("  {} ({transport})", server.name);
                if server.name != server.original {
                    let _ = write!(line, ", from `{}`", server.original);
                }
                let secrets: Vec<String> = settings
                    .iter()
                    .filter_map(|(key, setting)| match setting {
                        Setting::Secret { name, .. } => Some(format!("{key} as {name}")),
                        Setting::Missing { name, from } => {
                            Some(format!("{key} as {name} ({})", from.short()))
                        }
                        Setting::Literal(_) => None,
                    })
                    .collect();
                let literals: Vec<&str> = settings
                    .iter()
                    .filter(|(_, setting)| matches!(setting, Setting::Literal(_)))
                    .map(|(key, _)| *key)
                    .collect();
                if !secrets.is_empty() {
                    let _ = write!(line, "; secrets: {}", secrets.join(", "));
                }
                if !literals.is_empty() {
                    let _ = write!(
                        line,
                        "; kept literal (under {MIN_SECRET_CHARS} characters, not credentials): {}",
                        literals.join(", ")
                    );
                }
                report.line(&line);
                report.push(
                    "servers",
                    json!({
                        "name": server.name,
                        "original": server.original,
                        "client": source.readers[0].flag(),
                        "clients": reader_flags(source),
                        "scope": scope,
                        "file": source.path.display().to_string(),
                        "transport": transport,
                        "secrets": settings.iter().filter_map(|(key, setting)| match setting {
                            Setting::Secret { name, .. } => {
                                Some(json!({"setting": key, "secret": name.to_string()}))
                            }
                            Setting::Missing { name, from } => {
                                let (field, value) = from.json();
                                Some(json!({
                                    "setting": key,
                                    "secret": name.to_string(),
                                    field: value,
                                }))
                            }
                            Setting::Literal(_) => None,
                        }).collect::<Vec<_>>(),
                        "literal": literals,
                    }),
                );
            }
        }
    }
    print_skipped(skipped, report);
}

/// The servers skipped, and why: a line each, and the document's `skipped`.
fn print_skipped(skipped: &[Skipped], report: &mut Report) {
    for skip in skipped {
        report.line(format_args!(
            "  {}: skipped, {} ({})",
            skip.name,
            skip.reason,
            skip.path.display()
        ));
        report.push(
            "skipped",
            json!({
                "name": skip.name,
                "client": skip.client,
                "file": skip.path.display().to_string(),
                "reason": skip.reason,
            }),
        );
    }
}

/// The checks of the secrets that only read, made before anything is
/// written, by the dry run too (8161570990): for `env` and `file`, every
/// secret must be in `store` already, or this says what to add and stops,
/// then to run `again`. Those two cannot create the keys `serve` needs for
/// the config at `config_path` (`config_text`): the journal MAC key once it
/// refers to a secret, and the approval, resume and result keys once it
/// can ask or keep suspended runs. So they are checked with them, by the
/// rule `serve` and `doctor` use (#179; Q5 on #280); the keychain `serve`
/// writes them to itself.
/// A VS Code input or a goose `env_keys` value (`inputs`, each with what it
/// is) has no value to store: the store must hold it already, or `init`
/// says how to add it and stops (answer 2 of 8109468138).
/// The keychain is read only for those.
fn check_secrets(
    store: Store,
    config_path: &Path,
    config_text: &str,
    secrets: &[&Setting],
    inputs: &[(&SecretName, String)],
    again: &str,
) -> Result<(), Failure> {
    let settings = config::secrets_settings(config_text.as_bytes());
    let wanted: Vec<(&SecretName, &SecretString)> = secrets
        .iter()
        .filter_map(|setting| match setting {
            Setting::Secret { name, value } => Some((name, value)),
            _ => None,
        })
        .collect();
    let keys = match callgate::config::load(config_path, config_text.as_bytes()) {
        Ok(loaded) => host_keys(&loaded),
        // `init`'s own config always loads; failing that, the journal MAC
        // key, as before Q5.
        Err(_) if wanted.is_empty() && inputs.is_empty() => Vec::new(),
        Err(_) => vec![JOURNAL_MAC],
    };
    if wanted.is_empty() && inputs.is_empty() && keys.is_empty() {
        return Ok(());
    }
    match store {
        Store::Env => {
            let env = EnvStore::from_process();
            let mut lines: Vec<String> = wanted
                .iter()
                .filter(|(name, _)| block_on(env.get(name, None)).is_err())
                .map(|(name, _)| format!("export {}=…", env_var_name(name)))
                .collect();
            lines.extend(
                inputs
                    .iter()
                    .filter(|(name, _)| block_on(env.get(name, None)).is_err())
                    .map(|(name, note)| format!("export {}=…  # {note}", env_var_name(name))),
            );
            lines.extend(
                keys.iter()
                    .filter_map(|key| key_line(Store::Env, Some(&env), *key)),
            );
            if lines.is_empty() {
                return Ok(());
            }
            let message = format!(
                "the `env` store needs these variables; export them (each secret with its \
                 value from your client config), then run `{again}` again:"
            );
            Err(Failure::listing(codes::SECRET_MISSING, message, lines))
        }
        Store::File => {
            let path = settings.file.ok_or_else(|| {
                Failure::io(
                    "the `file` store's default file is in the user config directory, and none \
                     was found",
                )
            })?;
            let file = match FileStore::open(&path) {
                Ok(file) => Some(file),
                Err(error) if error.code() == "unreadable_file" && !path.exists() => None,
                Err(error) => return Err(Failure::new(error.code(), error.to_string())),
            };
            let mut lines: Vec<String> = wanted
                .iter()
                .filter(|(name, _)| {
                    file.as_ref()
                        .is_none_or(|file| block_on(file.get(name, None)).is_err())
                })
                .map(|(name, _)| FileStore::line(name))
                .collect();
            lines.extend(
                inputs
                    .iter()
                    .filter(|(name, _)| {
                        file.as_ref()
                            .is_none_or(|file| block_on(file.get(name, None)).is_err())
                    })
                    .map(|(name, note)| format!("{}  # {note}", FileStore::line(name))),
            );
            let reader = file.as_ref().map(|file| file as &dyn SecretStore);
            lines.extend(
                keys.iter()
                    .filter_map(|key| key_line(Store::File, reader, *key)),
            );
            if lines.is_empty() {
                return Ok(());
            }
            let message = format!(
                "the `file` store needs these lines in {} (each secret with its value from your \
                 client config; the file must be readable only by you, `chmod 600`), then run \
                 `{again}` again:",
                path.display()
            );
            Err(Failure::listing(codes::SECRET_MISSING, message, lines))
        }
        Store::Keychain => {
            if inputs.is_empty() {
                return Ok(());
            }
            let backend = callgate::secrets::open(&settings)
                .map_err(|error| Failure::new(error.code(), error.to_string()))?;
            let keychain = backend.store();
            let absent: Vec<String> = inputs
                .iter()
                .filter(|(name, _)| block_on(keychain.get(name, None)).is_err())
                .map(|(name, note)| format!("callgate secrets set {name}  # {note}"))
                .collect();
            if absent.is_empty() {
                return Ok(());
            }
            let message = format!(
                "the keychain needs these secrets, which a client file holds no value for; \
                 set each, then run `{again}` again:"
            );
            Err(Failure::listing(codes::SECRET_MISSING, message, absent))
        }
    }
}

/// Stores the secrets in the keychain, once [`check_secrets`] has passed;
/// the `env` and `file` stores hold them already. The names stored, so a
/// later failure can remove them.
fn store_secrets(
    store: Store,
    config_text: &str,
    secrets: &[&Setting],
) -> Result<Vec<SecretName>, Failure> {
    let wanted: Vec<(&SecretName, &SecretString)> = secrets
        .iter()
        .filter_map(|setting| match setting {
            Setting::Secret { name, value } => Some((name, value)),
            _ => None,
        })
        .collect();
    if store != Store::Keychain || wanted.is_empty() {
        return Ok(Vec::new());
    }
    let settings = config::secrets_settings(config_text.as_bytes());
    let backend = callgate::secrets::open(&settings)
        .map_err(|error| Failure::new(error.code(), error.to_string()))?;
    let keychain = backend.store();
    let mut stored = Vec::new();
    for (name, value) in wanted {
        let value = SecretString::from(value.expose_secret().to_owned());
        if let Err(error) = block_on(keychain.put(name, None, value)) {
            for name in &stored {
                let _ = block_on(keychain.delete(name, None));
            }
            return Err(Failure::new(error.code(), error.to_string()));
        }
        stored.push(name.clone());
    }
    Ok(stored)
}

/// What a VS Code input's line says it is.
const INPUT_NOTE: &str = "a VS Code input: the value you give VS Code when it asks";

/// The line to add for `key`, one of `serve`'s own keys, to `store`
/// (`env` or `file`, read from `reader`, or `None` when the file does not
/// exist yet), with what it is as a comment; `None` when it holds a valid
/// key. A new key of each is 32 random bytes as base64.
fn key_line(store: Store, reader: Option<&dyn SecretStore>, key: HostKey) -> Option<String> {
    let name = SecretName::parse(key.secret).ok()?;
    let why = match reader.map(|reader| block_on(reader.get(&name, None))) {
        Some(Ok(value)) => format!("{}; replace it", key.problem(value.expose_secret())?),
        _ => format!("the {}, which serve needs", key.noun),
    };
    Some(match store {
        Store::Env => format!("{}  # {why}", key.how_to("env")),
        _ => format!(
            "\"{}\" = \"<base64>\"  # {why}: 32 random bytes as base64, from \
             `head -c 32 /dev/urandom | base64`",
            key.secret
        ),
    })
}

/// `callgate init` with this run's flags, for "run … again": following it
/// writes the same config (#179). Quoted for a POSIX shell.
fn again(options: &Options) -> String {
    let mut command = "callgate init".to_owned();
    if let Some(client) = options.client {
        let _ = write!(command, " --client {}", client.flag());
    }
    let _ = write!(command, " --secrets {}", options.store.backend());
    if let Some(config) = &options.config {
        let _ = write!(
            command,
            " --config {}",
            shell_word(&config.display().to_string())
        );
    }
    command
}

/// `word` as one POSIX shell word: as it is when nothing in it is special
/// to a shell, otherwise in single quotes.
fn shell_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:@%+=,~".contains(c));
    if plain && !word.starts_with('~') {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// Removes secrets this run stored, after a later step failed.
fn forget(stored: &[SecretName]) {
    if stored.is_empty() {
        return;
    }
    let settings = config::secrets_settings(b"version = 1\n");
    if let Ok(backend) = callgate::secrets::open(&settings) {
        for name in stored {
            let _ = block_on(backend.store().delete(name, None));
        }
    }
}

/// `callgate.toml` for `servers`.
fn render_config(files: &[ClientFile], servers: &[Server], store: Store) -> String {
    let mut text = String::from("# Written by `callgate init` from:\n");
    for file in files {
        let _ = writeln!(
            text,
            "#   {} ({})",
            file.source.path.display(),
            file.source.reader_labels()
        );
    }
    text.push_str(
        "# There are no rules yet, so the gate denies every tool call. Add [[rule]]\n\
         # entries to allow what agents may do; `callgate check` validates the file.\n\
         version = 1\n\n[secrets]\n",
    );
    let _ = writeln!(text, "backend = {}", toml_string(store.backend()));
    // Where a rule's asks go once there are rules (gate.md, "Channels"):
    // the client, and `callgate approvals` in another shell (APP-005).
    text.push_str(
        "\n[approvals]\n# Where a rule's approval requests go: the client, and `callgate approvals`.\n\
         channels = [\"mcp\", \"terminal\"]\n",
    );
    for server in servers {
        let _ = writeln!(text, "\n[server.{}]", server.name);
        match &server.transport {
            Transport::Stdio {
                command,
                args,
                env,
                env_inherit,
            } => {
                let _ = writeln!(text, "command = {}", toml_string(command));
                if !args.is_empty() {
                    let items: Vec<String> = args.iter().map(|arg| toml_string(arg)).collect();
                    let _ = writeln!(text, "args = [{}]", items.join(", "));
                }
                if !env.is_empty() {
                    let items: Vec<String> = env
                        .iter()
                        .map(|(key, setting)| {
                            format!("{key} = {}", toml_string(&reference(setting)))
                        })
                        .collect();
                    let _ = writeln!(text, "env = {{ {} }}", items.join(", "));
                }
                if !env_inherit.is_empty() {
                    let items: Vec<String> =
                        env_inherit.iter().map(|name| toml_string(name)).collect();
                    let _ = writeln!(text, "env_inherit = [{}]", items.join(", "));
                }
            }
            Transport::Http {
                url, auth, headers, ..
            } => {
                let _ = writeln!(text, "url = {}", toml_string(url));
                if let Some(auth) = auth {
                    let _ = writeln!(text, "auth = {}", toml_string(&reference(auth)));
                }
                if !headers.is_empty() {
                    let items: Vec<String> = headers
                        .iter()
                        .map(|(name, setting)| {
                            format!(
                                "{} = {}",
                                toml_string(name),
                                toml_string(&reference(setting))
                            )
                        })
                        .collect();
                    let _ = writeln!(text, "headers = {{ {} }}", items.join(", "));
                }
            }
        }
    }
    text
}

fn reference(setting: &Setting) -> String {
    match setting {
        Setting::Secret { name, .. } | Setting::Missing { name, .. } => format!("secret:{name}"),
        Setting::Literal(value) => value.clone(),
    }
}

/// `value` as a TOML basic string.
fn toml_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// --- rewiring, backups and undo ------------------------------------------------------

/// How often an edit of a client file is tried when the file changed between
/// reading it and replacing it (another program writes it meanwhile).
const ATTEMPTS: usize = 5;

/// One servers object of a client file: its path of object keys, the hash
/// of the value `init` wrote there, and the entries `init` took out of it
/// (none in a version 2 record, whose objects were replaced whole).
#[derive(Clone)]
struct Section {
    keys: Vec<String>,
    written: String,
    removed: BTreeSet<String>,
}

/// One file `init` changed: where its backup is, and its sections.
struct Changed {
    file: PathBuf,
    backup: PathBuf,
    sections: Vec<Section>,
    /// How its entries were taken out (version 3); `None` for a version 2
    /// record (Phase 1), whose sections were replaced whole.
    splice: Option<Spliced>,
}

/// The format of a file whose entries `init` took out, and the entry it put
/// in their place.
struct Spliced {
    format: Format,
    entry: Value,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Jsonc => "jsonc",
            Format::Toml => "toml",
            Format::Yaml => "yaml",
        }
    }

    fn named(name: &str) -> Option<Format> {
        [Format::Json, Format::Jsonc, Format::Toml, Format::Yaml]
            .into_iter()
            .find(|format| format.name() == name)
    }
}

/// The entry `init` puts in `source`: this callgate, serving `config`, with
/// `"type": "stdio"` in VS Code's own files, whose page requires it
/// (8111972963).
fn callgate_entry_for(source: &Source, command: &str, config: &str) -> Value {
    if source.dialect == Dialect::Goose {
        // The fields goose's `stdio` extension cannot default, and `name`,
        // so goose writes it back under the same key (8113436632).
        return json!({
            "name": formats::ENTRY,
            "type": "stdio",
            "enabled": true,
            "cmd": command,
            "args": ["serve", "--stdio", "--config", config],
        });
    }
    let mut entry = Map::new();
    if source.typed_entry() {
        entry.insert("type".into(), json!("stdio"));
    }
    entry.insert("command".into(), json!(command));
    entry.insert(
        "args".into(),
        json!(["serve", "--stdio", "--config", config]),
    );
    Value::Object(entry)
}

/// Backs up every client file, records the backups for `--undo`, then takes
/// the imported entries out of each and puts its callgate entry in their
/// place, as [`plan_rewiring`] worked out.
fn rewire(
    files: &[ClientFile],
    rewirings: &[Rewiring],
    report: &mut Report,
) -> Result<(), Failure> {
    rewire_with(files, rewirings, &mut || {}, report)
}

/// One file's edit, worked out before anything is written.
struct Rewiring {
    entry: Value,
    /// The hashes of its sections as read, which they must still have.
    imported: Vec<String>,
    /// Its sections as the edit leaves them.
    sections: Vec<Section>,
}

/// Each file's edit, with one callgate entry serving `config`, worked out
/// and checked on the files as read, so a file the splice cannot edit
/// exactly stops `init` before it writes anything.
fn plan_rewiring(files: &[ClientFile], config: &str) -> Result<Vec<Rewiring>, Failure> {
    let exe = std::env::current_exe()
        .map_err(|error| Failure::io(format!("cannot find this callgate binary: {error}")))?;
    let command = exe.display().to_string();
    let mut rewirings = Vec::new();
    for file in files {
        let (path, format) = (&file.source.path, file.source.format);
        let entry = callgate_entry_for(&file.source, &command, config);
        let text = formats::rewired(path, format, &file.loaded, &file.cuts, &entry)?;
        let after = formats::load(path, format, text.as_bytes())?;
        let hash = |loaded: &Loaded, keys: &[String], removed: &BTreeSet<String>| {
            formats::section_hash_of(loaded, format, keys, removed).ok_or_else(|| {
                Failure::client_file(format!(
                    "cannot find `{}` in {}",
                    keys.join("."),
                    path.display()
                ))
            })
        };
        let mut imported = Vec::new();
        let mut sections = Vec::new();
        for cut in &file.cuts {
            imported.push(hash(&file.loaded, &cut.keys, &cut.removed)?);
            sections.push(Section {
                keys: cut.keys.clone(),
                written: hash(&after, &cut.keys, &cut.removed)?,
                removed: cut.removed.clone(),
            });
        }
        rewirings.push(Rewiring {
            entry,
            imported,
            sections,
        });
    }
    Ok(rewirings)
}

/// [`rewire`], running `between` after each edit is computed and before the
/// file is compared and replaced: where another program's write would land.
fn rewire_with(
    files: &[ClientFile],
    rewirings: &[Rewiring],
    between: &mut dyn FnMut(),
    report: &mut Report,
) -> Result<(), Failure> {
    let stamp = utc_stamp(SystemTime::now());
    let mut changed = Vec::new();
    for (file, rewiring) in files.iter().zip(rewirings) {
        let backup = backup_path(&file.source.path, &stamp);
        write_new(&backup, &file.bytes, Some(0o600)).map_err(|error| {
            Failure::file(format!(
                "cannot write the backup {}: {error}",
                backup.display()
            ))
        })?;
        changed.push(Changed {
            file: file.source.path.clone(),
            backup,
            sections: rewiring.sections.clone(),
            splice: Some(Spliced {
                format: file.source.format,
                entry: rewiring.entry.clone(),
            }),
        });
    }
    save_undo(&changed)?;
    for (file, rewiring) in files.iter().zip(rewirings) {
        rewire_file(
            &file.source.path,
            file.source.format,
            &file.cuts,
            &rewiring.imported,
            &rewiring.entry,
            between,
        )
        .map_err(|failure| {
            failure.and("; `callgate init --undo` restores every file changed so far")
        })?;
    }
    for (file, change) in files.iter().zip(&changed) {
        report.line(format_args!(
            "rewired: {} ({}backup: {})",
            change.file.display(),
            readers_note(&file.source),
            change.backup.display()
        ));
        report.push(
            "files",
            json!({
                "file": change.file.display().to_string(),
                "clients": reader_flags(&file.source),
                "backup": change.backup.display().to_string(),
            }),
        );
    }
    report.line(
        "Each backup is the original file, with any literal tokens or secrets it held, so it is \
         readable only by you (mode 600). `callgate init --undo` puts the original servers back \
         and deletes the backups; delete them yourself once you no longer need them.",
    );
    Ok(())
}

/// Takes each cut's entries out of the file at `path` (in `format`) and puts
/// `entry` in their place, if its sections still hold the `imported` values
/// (by hash).
fn rewire_file(
    path: &Path,
    format: Format,
    cuts: &[Cut],
    imported: &[String],
    entry: &Value,
    between: &mut dyn FnMut(),
) -> Result<(), Failure> {
    let shown = path.display();
    swap(
        path,
        |bytes| {
            let loaded = formats::load(path, format, bytes)?;
            for (cut, hash) in cuts.iter().zip(imported) {
                if formats::section_hash_of(&loaded, format, &cut.keys, &cut.removed).as_ref()
                    != Some(hash)
                {
                    return Err(Failure::new(
                        codes::SERVERS_CHANGED,
                        format!(
                            "the servers in {shown} changed while callgate init ran, so it was \
                             not rewired; run `callgate init --undo`, then `callgate init` again"
                        ),
                    ));
                }
            }
            formats::rewired(path, format, &loaded, cuts, entry).map(String::into_bytes)
        },
        between,
    )
}

/// Replaces the file at `path` (a symlink's target) with `edit` applied to
/// its content, if it is unchanged, byte for byte, just before the
/// replacement; otherwise `edit` runs again on the fresh content,
/// [`ATTEMPTS`] times in all. `between` runs after each edit (a test hook).
fn swap(
    path: &Path,
    mut edit: impl FnMut(&[u8]) -> Result<Vec<u8>, Failure>,
    between: &mut dyn FnMut(),
) -> Result<(), Failure> {
    let shown = path.display();
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    for _ in 0..ATTEMPTS {
        let gone = || Failure::file(format!("{shown} no longer exists"));
        let read = read_bytes(&target)?.ok_or_else(gone)?;
        let edited = edit(&read)?;
        between();
        let now = read_bytes(&target)?.ok_or_else(gone)?;
        if now != read {
            continue;
        }
        return replace(&target, &edited, mode_of(&target))
            .map_err(|error| Failure::file(format!("cannot rewrite {shown}: {error}")));
    }
    Err(Failure::file(format!(
        "{shown} kept changing while callgate wrote it ({ATTEMPTS} tries), so it was left as it \
         is; try again"
    )))
}

/// Why [`edit_sections`] did not edit.
enum Edit {
    /// A section no longer has the expected value.
    Changed,
    Failed(Failure),
}

impl From<Failure> for Edit {
    fn from(failure: Failure) -> Self {
        Edit::Failed(failure)
    }
}

/// `bytes` (the client file at `path`) with the value of each section in
/// `expected` replaced by `with(index, text, span)`, if each still has its
/// expected hash. Every byte outside those values stays as it is.
fn edit_sections(
    path: &Path,
    bytes: &[u8],
    expected: &[(Vec<String>, String)],
    with: impl Fn(usize, &str, &Range<usize>) -> Result<String, Failure>,
) -> Result<Vec<u8>, Edit> {
    let shown = path.display();
    let json = parse_json(path, bytes)?;
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Failure::client_file(format!("{shown} is not UTF-8")))?;
    let mut edits = Vec::new();
    for (index, (keys, hash)) in expected.iter().enumerate() {
        if value_at(&json, keys).map(section_hash).as_ref() != Some(hash) {
            return Err(Edit::Changed);
        }
        let span = value_span(text, keys)
            .ok_or_else(|| Failure::file(format!("cannot find `{}` in {shown}", keys.join("."))))?;
        let new = with(index, text, &span)?;
        edits.push((span, new));
    }
    Ok(splice(text, edits).into_bytes())
}

/// `text` with each range replaced; the ranges do not overlap.
fn splice(text: &str, mut edits: Vec<(Range<usize>, String)>) -> String {
    edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    let mut out = text.to_owned();
    for (range, new) in edits {
        out.replace_range(range, &new);
    }
    out
}

/// The value at `keys` inside `json`.
fn value_at<'a>(json: &'a Value, keys: &[String]) -> Option<&'a Value> {
    keys.iter().try_fold(json, |value, key| value.get(key))
}

/// Lowercase hex SHA-256 of `value` as compact JSON with object keys sorted,
/// so a client that writes the same servers in another layout or key order
/// gives the same hash.
fn section_hash(value: &Value) -> String {
    fn canonical(value: &Value, out: &mut String) {
        match value {
            Value::Object(map) => {
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                out.push('{');
                for (n, (key, item)) in entries.into_iter().enumerate() {
                    if n > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::String(key.clone()).to_string());
                    out.push(':');
                    canonical(item, out);
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for (n, item) in items.iter().enumerate() {
                    if n > 0 {
                        out.push(',');
                    }
                    canonical(item, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut text = String::new();
    canonical(value, &mut text);
    hex_sha256(&text)
}

/// Lowercase hex SHA-256 of `text`.
fn hex_sha256(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

fn backup_path(file: &Path, stamp: &str) -> PathBuf {
    let mut name = file.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".callgate-{stamp}.bak"));
    file.with_file_name(name)
}

/// `time` as `YYYYmmddTHHMMSSZ` (UTC).
fn utc_stamp(time: SystemTime) -> String {
    let seconds = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Days to a civil date (Howard Hinnant's algorithm), for dates after 1970.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).map_or(0o644, |m| m.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn mode_of(_path: &Path) -> u32 {
    0o644
}

/// Creates `path`, which must not exist, with `bytes` (and `mode` on Unix).
fn write_new(path: &Path, bytes: &[u8], mode: Option<u32>) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode.unwrap_or(0o644));
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Replaces `path` with `bytes` in one step (a temporary file, then a rename),
/// with `mode` on Unix.
fn replace(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".callgate-{}.tmp", std::process::id()));
    let temporary = path.with_file_name(name);
    let written = write_new(&temporary, bytes, Some(mode)).and_then(|()| {
        #[cfg(unix)]
        {
            // create_new's mode is reduced by the umask; set it exactly.
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        }
        fs::rename(&temporary, path)
    });
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

/// Where the last import's backups are recorded, in the user data directory.
fn undo_record() -> Option<PathBuf> {
    let set = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let data = if cfg!(windows) {
        set("APPDATA")
            .or_else(|| set("USERPROFILE").map(|home| home.join("AppData").join("Roaming")))
    } else if cfg!(target_os = "macos") {
        set("HOME").map(|home| home.join("Library").join("Application Support"))
    } else {
        set("XDG_DATA_HOME").or_else(|| set("HOME").map(|home| home.join(".local").join("share")))
    };
    data.map(|dir| dir.join("callgate").join("init-undo.json"))
}

fn save_undo(changed: &[Changed]) -> Result<(), Failure> {
    let record = undo_record()
        .ok_or_else(|| Failure::io("no user data directory is known to record the backups in"))?;
    // Version 3 (#17): each file's format and the entry put in, and each
    // section's removed entries by name. No entry's text: the backup has it,
    // and an entry can hold a secret.
    let files: Vec<Value> = changed
        .iter()
        .map(|change| {
            let mut file = json!({
                "file": change.file.display().to_string(),
                "backup": change.backup.display().to_string(),
                "sections": change
                    .sections
                    .iter()
                    .map(|section| json!({
                        "keys": section.keys,
                        "written": section.written,
                        "removed": section.removed,
                    }))
                    .collect::<Vec<_>>(),
            });
            if let Some(spliced) = &change.splice {
                file["format"] = json!(spliced.format.name());
                file["entry"] = spliced.entry.clone();
            }
            file
        })
        .collect();
    let mut bytes = serde_json::to_vec_pretty(&json!({"version": 3, "files": files}))
        .map_err(|error| Failure::io(error.to_string()))?;
    bytes.push(b'\n');
    let dir = record.parent().unwrap_or(Path::new("."));
    // callgate's own data directory, which also holds the default journal:
    // the user's alone (#299).
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .map_err(|error| Failure::io(format!("cannot create {}: {error}", dir.display())))?;
    replace(&record, &bytes, 0o600)
        .map_err(|error| Failure::io(format!("cannot write {}: {error}", record.display())))
}

/// `callgate init --undo`: puts the original servers back into each file
/// the last import changed, from its backup, and leaves the rest of the file
/// as it is now. It first checks that every section still holds what `init`
/// wrote; if one does not (the user or another tool changed the servers),
/// it changes nothing. A file `init` took entries out of gets them back in
/// their order at the callgate entry's place, or its backup whole when the
/// file is still byte for byte what `init` wrote. Each backup is deleted
/// once its file is restored. `callgate.toml` stays.
fn undo(report: &mut Report) -> Result<(), Failure> {
    report.set("undo", json!(true));
    undo_with(&mut || {}, report)
}

/// [`undo`], with [`swap`]'s test hook.
fn undo_with(between: &mut dyn FnMut(), report: &mut Report) -> Result<(), Failure> {
    let record = undo_record().ok_or_else(|| Failure::io("no user data directory is known"))?;
    let text = match fs::read(&record) {
        Ok(bytes) if bytes.len() <= 1024 * 1024 => bytes,
        Ok(_) => {
            return Err(Failure::io(format!(
                "{} is larger than 1 MiB",
                record.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(Failure::new(
                codes::NOTHING_TO_UNDO,
                "nothing to undo: no `callgate init` has changed a client config here",
            ));
        }
        Err(error) => {
            return Err(Failure::io(format!(
                "cannot read {}: {error}",
                record.display()
            )));
        }
    };
    let changed = parse_undo(&text).ok_or_else(|| {
        Failure::io(format!(
            "{} is not a record `callgate init` wrote",
            record.display()
        ))
    })?;

    // Check every file before changing any.
    let mut plans = Vec::new();
    let mut refused = Vec::new();
    for change in &changed {
        match plan_undo(change)? {
            Some(plan) => plans.push((change, plan)),
            None => refused.push(change),
        }
    }
    if !refused.is_empty() {
        let others: Vec<&Changed> = plans.iter().map(|(change, _)| *change).collect();
        return Err(Failure::new(
            codes::SERVERS_CHANGED,
            refused_undo(&refused, &others),
        ));
    }

    let mut failed = Vec::new();
    for (change, plan) in plans {
        let restored = match plan {
            Undo::AlreadyOriginal => Ok(()),
            Undo::Restore(originals) => restore(change, &originals, between),
            Undo::Unsplice(spliced) => unsplice(change, spliced, between),
        };
        match restored {
            Ok(()) => {
                let _ = fs::remove_file(&change.backup);
                report.line(format_args!(
                    "restored: {} (the servers from {})",
                    change.file.display(),
                    change.backup.display()
                ));
                report.push(
                    "restored",
                    json!({
                        "file": change.file.display().to_string(),
                        "backup": change.backup.display().to_string(),
                    }),
                );
            }
            Err(failure) => failed.push(failure),
        }
    }
    if let Some(first) = failed.first() {
        // One code for them all when they share it; else the file was not
        // restored.
        let code = if failed.iter().all(|failure| failure.code == first.code) {
            first.code
        } else {
            codes::FILE_CHANGED
        };
        let messages: Vec<&str> = failed.iter().map(|f| f.message.as_str()).collect();
        return Err(Failure::new(
            code,
            format!("could not restore everything: {}", messages.join("; ")),
        ));
    }
    let _ = fs::remove_file(&record);
    report.line("Everything else in those files is left as it is now, and so is callgate.toml.");
    Ok(())
}

/// Puts `originals`, the exact text of each original section, back into
/// `change`'s file, if its sections still hold what `init` wrote.
fn restore(
    change: &Changed,
    originals: &[String],
    between: &mut dyn FnMut(),
) -> Result<(), Failure> {
    let expected: Vec<(Vec<String>, String)> = change
        .sections
        .iter()
        .map(|section| (section.keys.clone(), section.written.clone()))
        .collect();
    swap(
        &change.file,
        |bytes| {
            edit_sections(&change.file, bytes, &expected, |index, _, _| {
                Ok(originals[index].clone())
            })
            .map_err(|error| match error {
                Edit::Changed => Failure::new(
                    codes::SERVERS_CHANGED,
                    format!(
                        "the servers in {} changed while callgate init --undo ran, so it was not \
                         restored; its original is in {}",
                        change.file.display(),
                        change.backup.display()
                    ),
                ),
                Edit::Failed(failure) => failure,
            })
        },
        between,
    )
}

/// Why `--undo` restores nothing: the files whose servers changed since
/// `init`, with their backups. `--undo` restores every file or none, so the
/// `others` it would have restored are named too, with the way to restore
/// them: put the changed files' servers back by hand, and `--undo` takes
/// those as already restored (the architect's read of #718, item 4).
fn refused_undo(refused: &[&Changed], others: &[&Changed]) -> String {
    let named: Vec<String> = refused
        .iter()
        .map(|change| {
            format!(
                "{} (its original is in {})",
                change.file.display(),
                change.backup.display()
            )
        })
        .collect();
    let mut message = format!(
        "the servers in {} changed since callgate init (by you or another tool), so nothing was \
         restored",
        named.join(", ")
    );
    if others.is_empty() {
        message.push_str("; copy the servers you want from the backup by hand");
        return message;
    }
    let files = |changes: &[&Changed]| {
        changes
            .iter()
            .map(|change| change.file.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let one = refused.len() == 1;
    // goose's entries are compared as written, so pasted back they must be
    // written as the backup writes them (8174381135, point 3).
    let goose = refused.iter().any(|change| {
        change
            .splice
            .as_ref()
            .is_some_and(|spliced| matches!(spliced.format, Format::Yaml))
    });
    let _ = write!(
        message,
        ": callgate init --undo restores every file or none, so {} {} not restored either. Put \
         the servers in {} back by hand as {}{}, take the `callgate` entry out, and callgate \
         init --undo then restores the others; or copy the servers you want from the {} by hand",
        files(others),
        if others.len() == 1 { "was" } else { "were" },
        files(refused),
        if one {
            "its backup has them"
        } else {
            "their backups have them"
        },
        if goose {
            " (goose's entries are compared as written, so as the backup writes them and in its \
             order)"
        } else {
            ""
        },
        if one { "backup" } else { "backups" },
    );
    message
}

/// Puts the entries `init` took out of `change`'s file back from its backup,
/// if its sections still hold what `init` wrote: the backup whole when the
/// file is still exactly what `init` made of it, otherwise each run of
/// entries in its order at the callgate entry's place, so that everything
/// changed since outside the servers stays (8151063400, point 4).
fn unsplice(change: &Changed, spliced: &Spliced, between: &mut dyn FnMut()) -> Result<(), Failure> {
    let format = spliced.format;
    let backup_bytes = read_bytes(&change.backup)?.ok_or_else(|| {
        Failure::file(format!("the backup {} is missing", change.backup.display()))
    })?;
    let backup = formats::load(&change.backup, format, &backup_bytes)?;
    let cuts: Vec<Cut> = change
        .sections
        .iter()
        .map(|section| Cut {
            keys: section.keys.clone(),
            scope: "",
            removed: section.removed.clone(),
        })
        .collect();
    // What `init` wrote, made again from the backup: the edit is a function
    // of the text alone.
    let rewired = formats::rewired(&change.file, format, &backup, &cuts, &spliced.entry).ok();
    let changed = |why: &str| {
        Failure::new(
            codes::SERVERS_CHANGED,
            format!(
                "the servers in {} {why}, so it was not restored; its original is in {}",
                change.file.display(),
                change.backup.display()
            ),
        )
    };
    swap(
        &change.file,
        |bytes| {
            let current = formats::load(&change.file, format, bytes)?;
            for section in &change.sections {
                let now =
                    formats::section_hash_of(&current, format, &section.keys, &section.removed);
                if now.as_ref() != Some(&section.written) {
                    return Err(changed("changed while callgate init --undo ran"));
                }
            }
            if rewired
                .as_deref()
                .is_some_and(|text| text.as_bytes() == bytes)
            {
                return Ok(backup_bytes.clone());
            }
            match formats::restored(&change.file, format, &current, &backup, &cuts) {
                Ok(Some(text)) => Ok(text.into_bytes()),
                Ok(None) => Err(changed(
                    "no longer hold callgate's entry as callgate init wrote it",
                )),
                // The servers put back would not read as the backup's, or
                // the file's other values would change (ruling 8182336724
                // on #718): nothing is written, and the backup is named.
                Err(failure) => Err(Failure::new(
                    failure.code,
                    format!(
                        "{}: callgate init --undo could not put its servers back without \
                         changing something else in the file, so it left the file as it is; \
                         its original is in {}: copy the servers you want from it by hand",
                        change.file.display(),
                        change.backup.display()
                    ),
                )),
            }
        },
        between,
    )
}

/// What `--undo` does to one file.
enum Undo<'a> {
    /// The sections already hold the original servers: `init` stopped before
    /// it rewrote this file.
    AlreadyOriginal,
    /// The sections hold what `init` wrote; put back each original value, as
    /// its exact text from the backup, in the order of the sections (a
    /// version 2 record).
    Restore(Vec<String>),
    /// The sections hold what `init` wrote; put back the entries it took out
    /// (a version 3 record).
    Unsplice(&'a Spliced),
}

/// What `--undo` would do to `change`'s file, or `None` when its servers
/// changed since `init` and it must not be touched.
fn plan_undo(change: &Changed) -> Result<Option<Undo<'_>>, Failure> {
    if let Some(spliced) = &change.splice {
        return plan_unsplice(change, spliced);
    }
    let backup = read_bytes(&change.backup)?.ok_or_else(|| {
        Failure::file(format!("the backup {} is missing", change.backup.display()))
    })?;
    let backup_json = parse_json(&change.backup, &backup)?;
    let backup_text = std::str::from_utf8(&backup)
        .map_err(|_| Failure::client_file(format!("{} is not UTF-8", change.backup.display())))?;
    let target = fs::canonicalize(&change.file).unwrap_or_else(|_| change.file.clone());
    let Some(current) = read_bytes(&target)? else {
        return Ok(None);
    };
    let current = parse_json(&change.file, &current)?;
    let mut originals = Vec::new();
    let (mut written, mut original) = (true, true);
    for section in &change.sections {
        let now = value_at(&current, &section.keys).map(section_hash);
        let before = value_at(&backup_json, &section.keys).map(section_hash);
        written &= now.as_ref() == Some(&section.written);
        original &= now.is_some() && now == before;
        let span = value_span(backup_text, &section.keys).ok_or_else(|| {
            Failure::file(format!(
                "cannot find `{}` in the backup {}",
                section.keys.join("."),
                change.backup.display()
            ))
        })?;
        originals.push(backup_text[span].to_owned());
    }
    Ok(if written {
        Some(Undo::Restore(originals))
    } else if original {
        Some(Undo::AlreadyOriginal)
    } else {
        None
    })
}

/// [`plan_undo`] for a file `init` took entries out of: the sections are
/// compared by their values, so a file written in another layout since
/// still undoes, and one whose servers changed does not.
fn plan_unsplice<'a>(change: &Changed, spliced: &'a Spliced) -> Result<Option<Undo<'a>>, Failure> {
    let format = spliced.format;
    let backup = read_bytes(&change.backup)?.ok_or_else(|| {
        Failure::file(format!("the backup {} is missing", change.backup.display()))
    })?;
    let backup = formats::load(&change.backup, format, &backup)?;
    let target = fs::canonicalize(&change.file).unwrap_or_else(|_| change.file.clone());
    let Some(current) = read_bytes(&target)? else {
        return Ok(None);
    };
    let current = formats::load(&change.file, format, &current)?;
    let (mut written, mut original) = (true, true);
    for section in &change.sections {
        let now = formats::section_hash_of(&current, format, &section.keys, &section.removed);
        let before = formats::section_hash_of(&backup, format, &section.keys, &section.removed);
        written &= now.as_ref() == Some(&section.written);
        original &= now.is_some() && now == before;
    }
    Ok(if written {
        Some(Undo::Unsplice(spliced))
    } else if original {
        Some(Undo::AlreadyOriginal)
    } else {
        None
    })
}

/// The record `save_undo` wrote: version 3, or version 2 from Phase 1.
fn parse_undo(bytes: &[u8]) -> Option<Vec<Changed>> {
    let record: Value = serde_json::from_slice(bytes).ok()?;
    let version = record.get("version")?;
    let spliced = if version == &json!(3) {
        true
    } else if version == &json!(2) {
        false
    } else {
        return None;
    };
    record
        .get("files")?
        .as_array()?
        .iter()
        .map(|entry| {
            let sections = entry
                .get("sections")?
                .as_array()?
                .iter()
                .map(|section| {
                    Some(Section {
                        keys: section
                            .get("keys")?
                            .as_array()?
                            .iter()
                            .map(|key| key.as_str().map(str::to_owned))
                            .collect::<Option<Vec<_>>>()?,
                        written: section.get("written")?.as_str()?.to_owned(),
                        removed: match section.get("removed") {
                            None if !spliced => BTreeSet::new(),
                            removed => removed?
                                .as_array()?
                                .iter()
                                .map(|name| name.as_str().map(str::to_owned))
                                .collect::<Option<_>>()?,
                        },
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            let splice = if spliced {
                Some(Spliced {
                    format: Format::named(entry.get("format")?.as_str()?)?,
                    entry: entry.get("entry")?.clone(),
                })
            } else {
                None
            };
            Some(Changed {
                file: PathBuf::from(entry.get("file")?.as_str()?),
                backup: PathBuf::from(entry.get("backup")?.as_str()?),
                sections,
                splice,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CON-002: `init` prints only through `init/printed.rs`, which escapes
    /// what it prints (`escape::line`, `escape::json`). The row is a rule on
    /// what the rest of `init`'s code may name, so a new way to print fails
    /// it until someone has decided that it does not print (the architect's
    /// 6561248829, point 3, and 6561566842, finding 1):
    /// - every macro it uses is on `MACROS`;
    /// - every `crate` is `crate::` and a name on `ITEMS`, or `crate::{…}`
    ///   closed on the same line with only names on `ITEMS`, or the
    ///   visibility `pub(crate)`; what the row cannot read this way fails it
    ///   (the architect's 6562748336);
    /// - the word `super` does not stand in `init.rs`, nor `super::super` in
    ///   the files of `init/`;
    /// - the words `stdout` and `stderr` do not stand in it at all;
    /// - `io::Write` is named in `init.rs` alone, and `write!` and
    ///   `writeln!` write into a plain local name.
    ///
    /// A line is cut at `//` only when it holds no `"` at all; the rows, after
    /// `mod tests`, are not read.
    #[test]
    fn con_002_init_prints_only_through_its_printer() {
        const MACROS: [&str; 9] = [
            "format",
            "json",
            "write",
            "vec",
            "format_args",
            "writeln",
            "matches",
            "cfg",
            "unreachable",
        ];
        const ITEMS: [&str; 5] = ["escape", "runtime", "Output", "block_on", "codes"];
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let printer = src.join("init/printed.rs");
        assert!(printer.is_file(), "init has no printer, init/printed.rs");
        let mut files = vec![src.join("init.rs")];
        for entry in std::fs::read_dir(src.join("init")).expect("src/init") {
            files.push(entry.expect("an entry").path());
        }
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let mut found = Vec::new();
        for file in files.iter().filter(|file| **file != printer) {
            let text = std::fs::read_to_string(file).expect("a source file");
            let code_end = text.find("#[cfg(test)]\nmod tests {").unwrap_or(text.len());
            let main = file.ends_with("init.rs");
            // The code of each line: cut at `//` only when the line holds no
            // `"` at all, so what is dropped is a comment and never code; a
            // line of a string over lines is read whole, `//` in it or not
            // (the architect's 6562880643).
            let lines: Vec<&str> = text[..code_end]
                .lines()
                .map(|line| match line.find("//") {
                    Some(at) if !line.contains('"') => &line[..at],
                    _ => line,
                })
                .collect();
            for (number, code) in lines.iter().enumerate() {
                let at = format!("{}:{}: {}", file.display(), number + 1, code.trim());
                let mut fail = |why: String| found.push(format!("{at}\n  {why}"));
                // Macros: a name, `!`, then `(`, `[` or `{`.
                for (bang, _) in code.match_indices('!') {
                    let after = code[bang + 1..].trim_start();
                    if !after.starts_with(['(', '[', '{']) {
                        continue;
                    }
                    let before = &code[..bang];
                    let name = &before[before.rfind(|c: char| !word(c)).map_or(0, |i| i + 1)..];
                    if !name.is_empty() && !MACROS.contains(&name) {
                        fail(format!(
                            "uses `{name}!`, which this row does not allow: decide first whether \
                             it prints, and add it to MACROS only if it does not"
                        ));
                    }
                }
                // The CLI's own items, by their spelling: every `crate` is
                // `crate::` and an allowed name, or `crate::{…}` closed on
                // the same line with only allowed names; anything else
                // (a group over lines, `crate as`, `crate::*`) the row
                // cannot read, and fails.
                for (start, _) in code.match_indices("crate") {
                    let before = code[..start].chars().next_back();
                    let rest = &code[start + "crate".len()..];
                    if before.is_some_and(word) || rest.starts_with(word) {
                        continue;
                    }
                    // `pub(crate)`, a visibility, names no item of the CLI.
                    if code[..start].ends_with("pub(") && rest.starts_with(')') {
                        continue;
                    }
                    let allowed = if let Some(list) = rest.strip_prefix("::{") {
                        list.split_once('}').is_some_and(|(names, _)| {
                            names
                                .split(',')
                                .map(str::trim)
                                .filter(|name| !name.is_empty())
                                .all(|name| ITEMS.contains(&name))
                        })
                    } else if let Some(path) = rest.strip_prefix("::") {
                        ITEMS.contains(&path.split(|c: char| !word(c)).next().unwrap_or_default())
                    } else {
                        false
                    };
                    if !allowed {
                        fail(
                            "names `crate` in a way this row does not allow: put a `use` of the \
                             CLI's items on one line, and decide first whether a new item \
                             prints, adding it to ITEMS only if it does not"
                                .to_owned(),
                        );
                    }
                }
                // `super`: in init.rs the crate's root, and `super::super` in
                // the files of init/.
                for (start, _) in code.match_indices("super") {
                    let before = code[..start].chars().next_back();
                    let rest = &code[start + "super".len()..];
                    if before.is_some_and(word) || rest.starts_with(word) {
                        continue;
                    }
                    if main || rest.starts_with("::super") {
                        fail(
                            "names the crate's root by `super`: name it as `crate::` and an \
                             allowed item"
                                .to_owned(),
                        );
                    }
                }
                // `stdout` and `stderr`, as words.
                for name in ["stdout", "stderr"] {
                    for (start, _) in code.match_indices(name) {
                        let before = code[..start].chars().next_back();
                        let after = code[start + name.len()..].chars().next();
                        if !before.is_some_and(word) && !after.is_some_and(word) {
                            fail(format!("names `{name}`"));
                        }
                    }
                }
                if !main && code.contains("io::Write") {
                    fail("names `io::Write` outside init.rs".to_owned());
                }
                // `write!` and `writeln!` into a plain local name; the name may
                // stand on the next line.
                for call in ["write!(", "writeln!("] {
                    for (start, _) in code.match_indices(call) {
                        let mut rest = code[start + call.len()..].trim();
                        if rest.is_empty() {
                            rest = lines.get(number + 1).map_or("", |next| next.trim());
                        }
                        let target = rest.split(',').next().unwrap_or_default().trim();
                        let plain = target
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
                            && target.chars().all(word);
                        if !plain {
                            fail(format!(
                                "`{call}` writes into `{target}`, not a plain local name"
                            ));
                        }
                    }
                }
            }
        }
        assert!(
            found.is_empty(),
            "init prints around its printer:\n{}",
            found.join("\n")
        );
    }

    /// `init --help` with its lines joined, as a reader takes it.
    fn init_help() -> String {
        crate::INIT_HELP
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// #762, criterion 2: `init --help` names the files of every client
    /// `--client` takes, as "<client> (<files>)". A client the flag takes and
    /// the help does not name fails here.
    #[test]
    fn dx_001_init_help_names_the_files_of_every_client_the_flag_takes() {
        let command = crate::cli();
        let init = command.find_subcommand("init").expect("init");
        let flag = init
            .get_arguments()
            .find(|arg| arg.get_id() == "client")
            .expect("--client");
        let taken = flag.get_possible_values();
        assert!(!taken.is_empty(), "--client takes no value");
        let help = init_help();
        let missing: Vec<&str> = taken
            .iter()
            .map(|value| {
                Client::parse(value.get_name())
                    .unwrap_or_else(|| panic!("--client {} is no client", value.get_name()))
            })
            .filter(|client| !help.contains(&format!("{} (", client.label())))
            .map(Client::label)
            .collect();
        assert!(
            missing.is_empty(),
            "init --help names no files of {missing:?}"
        );
    }

    /// #762, criterion 1: the help says that a goose `env_keys` entry becomes
    /// a secret the store must already hold, as it says of a VS Code input.
    #[test]
    fn dx_001_init_help_says_a_goose_env_keys_entry_is_a_secret_the_store_must_hold() {
        let help = init_help();
        let said = help.split(". ").any(|sentence| {
            sentence.contains("goose")
                && sentence.contains("env_keys")
                && sentence.contains("becomes a secret the store must")
        });
        assert!(
            said,
            "init --help does not say what becomes of goose's env_keys: {help}"
        );
    }

    /// CON-002: a name is claimed in a few tries however many names share
    /// its base or the stem a suffix cuts it to (the architect's 6561566842
    /// and 6562002589). Two shapes, for server names and for secret names:
    /// one base used n times, and n bases of 64 characters that differ in
    /// their last characters, each used twice. For n, 2n and 4n claims, the
    /// tries made are at most 2.2 and 4.4 times the first. Counted, not
    /// timed.
    #[test]
    fn con_002_a_name_is_claimed_in_a_few_tries_however_many_share_its_base() {
        fn tries(bases: &[String], uses: usize) -> f64 {
            let mut names = Names::default();
            for base in bases {
                for _ in 0..uses {
                    names.claim(base);
                }
            }
            names.tries as f64
        }
        type Shape = fn(usize) -> (Vec<String>, usize);
        let shapes: [(&str, Shape); 4] = [
            ("server names, one base", |n| {
                (vec![server_name("my server")], n)
            }),
            ("secret names, one base", |n| {
                (vec![secret_base("srv", "TOKEN")], n)
            }),
            ("server names, bases of 64 characters", |n| {
                let bases = (0..n)
                    .map(|i| server_name(&format!("{}{i:05}", "a".repeat(59))))
                    .collect();
                (bases, 2)
            }),
            ("secret names, bases of 64 characters", |n| {
                let bases = (0..n)
                    .map(|i| secret_base(&"a".repeat(57), &format!("K{i:05}")))
                    .collect();
                (bases, 2)
            }),
        ];
        for (what, shape) in shapes {
            let count = |n: usize| {
                let (bases, uses) = shape(n);
                assert!(bases.iter().all(|base| base.len() <= MAX_NAME), "{what}");
                tries(&bases, uses)
            };
            let (one, two, four) = (count(200), count(400), count(800));
            assert!(two / one <= 2.2, "{what}: 2x: {two} tries of {one}");
            assert!(four / one <= 4.4, "{what}: 4x: {four} tries of {one}");
        }
    }

    #[test]
    fn con_002_server_names_follow_the_rule_and_collisions_get_a_suffix() {
        let mut names = Names::default();
        assert_eq!(names.claim(&server_name("My Notes")), "My-Notes");
        assert_eq!(names.claim(&server_name("My-Notes")), "My-Notes-2");
        assert_eq!(names.claim(&server_name("my-notes")), "my-notes-3");
        assert_eq!(server_name("  @@ "), "server");
        assert_eq!(server_name("a.b/c"), "a-b-c");
        assert_eq!(server_name("my__notes___v2"), "my_notes_v2");
        assert_eq!(server_name(&"x".repeat(100)).len(), MAX_NAME);
    }

    #[test]
    fn con_002_secret_names_are_server_dash_key_in_lower_case() {
        assert_eq!(
            secret_base("github", "GITHUB_PERSONAL_ACCESS_TOKEN"),
            "github-github-personal-access-token"
        );
        assert_eq!(secret_base("My-Notes", "API_KEY"), "my-notes-api-key");
        assert_eq!(secret_base("_x", "Y"), "x-y");
        let long = secret_base(&"s".repeat(60), "KEY_NAME");
        assert!(SecretName::parse(&long).is_ok(), "{long}");
    }

    /// CON-002: `${VAR}` references are expanded within the field's bound,
    /// checked while the text is built: a field of thousands of references
    /// to a long variable stops at 64 KiB, having taken from the
    /// environment no more than the bound and one value, and the refusal
    /// names the field and not the value.
    #[test]
    fn con_002_variables_stop_at_the_fields_bound_while_they_expand() {
        let value = "v".repeat(1024);
        let built = std::cell::Cell::new(0usize);
        let lookup = |name: &str| {
            (name == "LONG").then(|| {
                built.set(built.get() + value.len());
                value.clone()
            })
        };
        let text = "${LONG}".repeat(5000);
        let Err(failure) = expand_with(&text, "s", "args", &lookup) else {
            panic!("past the bound, and not refused");
        };
        assert!(
            built.get() <= MAX_TEXT + value.len(),
            "{} bytes built before the refusal",
            built.get()
        );
        assert!(
            failure.message.contains("`args`") && failure.message.contains("64 KiB"),
            "{}",
            failure.message
        );
        assert!(
            !failure.message.contains(&value[..64]),
            "{}",
            failure.message
        );
    }

    #[test]
    fn con_002_variables_expand_with_defaults_and_an_unset_one_stops() {
        let lookup = |name: &str| (name == "SET").then(|| "value".to_owned());
        let expanded = |text: &str| expand_with(text, "s", "command", &lookup).ok();
        assert_eq!(expanded("${SET}/x").as_deref(), Some("value/x"));
        assert_eq!(expanded("${UNSET:-d}").as_deref(), Some("d"));
        assert_eq!(
            expanded("$HOME ${not-a-name} ${open").as_deref(),
            Some("$HOME ${not-a-name} ${open")
        );
        let Err(Failure { code, message, .. }) = expand_with("${UNSET}", "shop", "env", &lookup)
        else {
            panic!("an unset variable expanded");
        };
        assert!(
            message.contains("UNSET") && message.contains("shop"),
            "{message}"
        );
        assert_eq!(code, codes::INVALID_SERVER);
    }

    #[test]
    fn con_002_toml_strings_escape_everything_toml_needs() {
        assert_eq!(toml_string(r#"a "q" \ b"#), r#""a \"q\" \\ b""#);
        assert_eq!(toml_string("l1\nl2\t\u{1}"), "\"l1\\nl2\\t\\u0001\"");
        let text = format!("k = {}", toml_string("x\"\\\n\u{7f}y"));
        let parsed = toml::de::DeTable::parse(&text).expect("TOML");
        assert_eq!(
            parsed.get_ref().get("k").and_then(|v| v.get_ref().as_str()),
            Some("x\"\\\n\u{7f}y")
        );
    }

    #[test]
    fn con_002_backup_stamps_are_utc() {
        assert_eq!(utc_stamp(UNIX_EPOCH), "19700101T000000Z");
        let leap = UNIX_EPOCH + std::time::Duration::from_secs(951_782_400 + 3661); // 2000-02-29 01:01:01
        assert_eq!(utc_stamp(leap), "20000229T010101Z");
        let later = UNIX_EPOCH + std::time::Duration::from_secs(1_793_494_800); // 2026-11-01 01:00:00
        assert_eq!(utc_stamp(later), "20261101T010000Z");
    }

    #[test]
    fn con_002_only_a_bearer_token_can_be_imported_from_a_header() {
        assert_eq!(bearer_token("Bearer abc123").as_deref(), Some("abc123"));
        assert_eq!(bearer_token("bearer  abc123 ").as_deref(), Some("abc123"));
        assert_eq!(bearer_token("Basic dXNlcjpwYXNz"), None);
        assert_eq!(bearer_token("Bearer"), None);
    }

    #[test]
    fn con_002_the_callgate_entry_is_recognized() {
        assert!(is_callgate_entry(
            &json!({"command": "/usr/local/bin/callgate", "args": ["serve", "--stdio"]})
        ));
        assert!(is_callgate_entry(
            &json!({"command": "C:\\bin\\callgate.exe", "args": ["serve", "--stdio"]})
        ));
        assert!(!is_callgate_entry(
            &json!({"command": "callgate", "args": ["check"]})
        ));
        assert!(!is_callgate_entry(
            &json!({"command": "other", "args": ["serve", "--stdio"]})
        ));
    }

    /// #178: the entry `init` writes now names its config; the one an
    /// earlier `init` wrote, without `--config`, is still recognized above.
    #[test]
    fn con_002_the_callgate_entry_with_its_config_is_recognized() {
        let callgate = |args: Value| json!({"command": "/usr/local/bin/callgate", "args": args});
        assert!(is_callgate_entry(&callgate(json!([
            "serve",
            "--stdio",
            "--config",
            "/home/me/.config/callgate/callgate.toml"
        ]))));
        for args in [
            json!(["serve", "--stdio", "--config"]),
            json!(["serve", "--stdio", "--config", ""]),
            json!(["serve", "--stdio", "--config", 7]),
            json!([
                "serve",
                "--stdio",
                "--config",
                "/a.toml",
                "--http",
                "127.0.0.1:1"
            ]),
            json!(["serve", "--stdio", "--log-level", "debug"]),
        ] {
            assert!(!is_callgate_entry(&callgate(args.clone())), "{args}");
        }
    }

    #[test]
    fn con_002_client_entries_are_checked_strictly() {
        let mut secrets = Names::default();
        let refused = |entry: Value| {
            let mut secrets = Names::default();
            match transport("s", "s", &entry, &mut secrets) {
                Err(Failure { code, message, .. }) => {
                    assert_eq!(code, codes::INVALID_SERVER, "{message}");
                    message
                }
                Ok(_) => panic!("accepted {entry}"),
            }
        };
        assert!(refused(json!("npx")).contains("not an object"));
        assert!(refused(json!({"args": []})).contains("neither"));
        assert!(refused(json!({"command": "x", "args": "--flag"})).contains("not a list"));
        assert!(
            refused(json!({"command": "x", "env": {"A-B": "value"}})).contains("not a valid name")
        );
        assert!(refused(json!({"type": "ws", "url": "wss://x"})).contains("cannot import"));
        let reserved =
            refused(json!({"url": "https://x/mcp", "headers": {"Host": "secret-value"}}));
        assert!(
            reserved.contains("Host") && !reserved.contains("secret-value"),
            "{reserved}"
        );
        let short = refused(json!({"url": "https://x/mcp", "headers": {"X-Key": "abc"}}));
        assert!(short.contains("X-Key"), "{short}");
        assert!(
            refused(json!({"url": "https://x/mcp?key=${KEY}"})).contains("refers to a variable")
        );
        let Ok(Transport::Stdio { env, .. }) = transport(
            "s",
            "s",
            &json!({"command": "x", "env": {"DEBUG": "1", "TOKEN": "long-value"}}),
            &mut secrets,
        ) else {
            panic!("a valid entry was refused");
        };
        assert!(
            matches!(&env[0].1, Setting::Literal(value) if value == "1"),
            "a short value stays literal"
        );
        assert!(matches!(&env[1].1, Setting::Secret { name, .. } if name.as_str() == "s-token"));
    }

    fn keys(path: &[&str]) -> Vec<String> {
        path.iter().map(|key| (*key).to_owned()).collect()
    }

    /// A client file in a fresh directory, and its sections' paths.
    fn client(text: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(".claude.json");
        fs::write(&path, text).expect("write");
        (dir, path)
    }

    const CLIENT: &str = r#"{
    "numStartups": 3,
    "mcpServers": {
        "notes": {"command": "notes-mcp", "env": {"TOKEN": "tok3n-value"}}
    },
    "projects": {
        "/p": {"allowedTools": [], "mcpServers": {"db": {"command": "db-mcp"}}}
    },
    "zeta": "last"
}
"#;

    fn entry() -> Value {
        json!({"callgate": {"command": "/bin/callgate", "args": ["serve", "--stdio"]}})
    }

    /// The cuts that take every entry out of `CLIENT`'s two sections, and
    /// the sections' hashes as read.
    fn cuts_of(text: &str) -> (Vec<Cut>, Vec<String>) {
        let json: Value = serde_json::from_str(text).expect("json");
        sections_of(text)
            .into_iter()
            .map(|(keys, hash)| {
                let removed = value_at(&json, &keys)
                    .and_then(Value::as_object)
                    .expect("an object")
                    .keys()
                    .cloned()
                    .collect();
                let cut = Cut {
                    keys,
                    scope: "user scope",
                    removed,
                };
                (cut, hash)
            })
            .unzip()
    }

    /// Rewires the file at `path` from `CLIENT` as `init` does now.
    fn rewire_client(path: &Path, between: &mut dyn FnMut()) -> Result<(), Failure> {
        let (cuts, imported) = cuts_of(CLIENT);
        rewire_file(
            path,
            Format::Json,
            &cuts,
            &imported,
            &entry()["callgate"],
            between,
        )
    }

    /// Rewires the file at `path` from `CLIENT` as Phase 1's `init` did,
    /// replacing each section whole, for the version 2 undo.
    fn rewire_v2(path: &Path) {
        let edited = edit_sections(
            path,
            CLIENT.as_bytes(),
            &sections_of(CLIENT),
            |_, text, span| Ok(callgate::client_files::render_value(text, span, &entry())),
        )
        .ok()
        .expect("edited");
        fs::write(path, edited).expect("write");
    }

    fn sections_of(text: &str) -> Vec<(Vec<String>, String)> {
        let json: Value = serde_json::from_str(text).expect("json");
        [
            keys(&["mcpServers"]),
            keys(&["projects", "/p", "mcpServers"]),
        ]
        .into_iter()
        .map(|path| {
            let hash = section_hash(value_at(&json, &path).expect("section"));
            (path, hash)
        })
        .collect()
    }

    #[test]
    fn con_002_the_scanner_finds_a_value_by_its_keys() {
        let text = r#" { "a" : {"x\"}": "}{", "b": [1, {"c": 2}]}, "a": {"b": true} } "#;
        // The last of a repeated key counts, as for the parser.
        let span = value_span(text, &keys(&["a", "b"])).expect("found");
        assert_eq!(&text[span], "true");
        let span = value_span(text, &keys(&["a"])).expect("found");
        assert_eq!(&text[span], r#"{"b": true}"#);
        assert_eq!(value_span(text, &keys(&["a", "b", "c"])), None);
        assert_eq!(value_span(text, &keys(&["missing"])), None);
        let escaped = r#"{"mcpServers": 1}"#;
        let span = value_span(escaped, &keys(&["mcpServers"])).expect("escaped key");
        assert_eq!(&escaped[span], "1");
    }

    /// Only the sections change; every other byte, the key order and the
    /// layout stay, and the new section is indented like the old one.
    #[test]
    fn con_002_a_rewrite_changes_only_the_server_sections() {
        let path = Path::new("/c.json");
        let edited = edit_sections(
            path,
            CLIENT.as_bytes(),
            &sections_of(CLIENT),
            |_, text, span| Ok(callgate::client_files::render_value(text, span, &entry())),
        )
        .ok()
        .expect("edited");
        let edited = String::from_utf8(edited).expect("UTF-8");
        let expected = r#"{
    "numStartups": 3,
    "mcpServers": {
        "callgate": {
            "args": [
                "serve",
                "--stdio"
            ],
            "command": "/bin/callgate"
        }
    },
    "projects": {
        "/p": {"allowedTools": [], "mcpServers": {"callgate":{"args":["serve","--stdio"],"command":"/bin/callgate"}}}
    },
    "zeta": "last"
}
"#;
        assert_eq!(edited, expected);
        let json: Value = serde_json::from_str(&edited).expect("still JSON");
        assert_eq!(json["mcpServers"], entry());
        assert_eq!(json["numStartups"], 3);
    }

    /// The other program writes between the edit and the replacement: the
    /// edit is redone on its content, so its change is kept.
    #[test]
    fn con_002_a_concurrent_write_elsewhere_in_the_file_is_kept() {
        let (_dir, path) = client(CLIENT);
        let mut writes = 0;
        let mut client_writes = || {
            if writes == 0 {
                let text = fs::read_to_string(&path).expect("read");
                fs::write(
                    &path,
                    text.replace("\"numStartups\": 3", "\"numStartups\": 4"),
                )
                .expect("write");
            }
            writes += 1;
        };

        rewire_client(&path, &mut client_writes).expect("rewired");

        assert_eq!(writes, 2, "the edit ran again on the fresh content");
        let json: Value = serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
        assert_eq!(json["numStartups"], 4, "the client's write was lost");
        assert_eq!(json["mcpServers"], entry());
        assert_eq!(json["projects"]["/p"]["mcpServers"], entry());
    }

    /// The other program changes the servers themselves: the import no
    /// longer matches, so the file is left as that program wrote it.
    #[test]
    fn con_002_a_concurrent_change_to_the_servers_stops_the_rewrite() {
        let (_dir, path) = client(CLIENT);
        let changed = CLIENT.replace("db-mcp", "db-mcp-2");
        let mut client_writes = || fs::write(&path, &changed).expect("write");

        let failure = rewire_client(&path, &mut client_writes).expect_err("the servers changed");

        assert!(
            failure.message.contains("changed while callgate init ran"),
            "{}",
            failure.message
        );
        assert_eq!(failure.code, codes::SERVERS_CHANGED);
        assert_eq!(fs::read_to_string(&path).expect("read"), changed);
    }

    #[test]
    fn con_002_a_file_that_keeps_changing_is_left_alone() {
        let (_dir, path) = client(CLIENT);
        let mut n = 0;
        let mut client_writes = || {
            n += 1;
            let text = CLIENT.replace("\"zeta\": \"last\"", &format!("\"zeta\": \"{n}\""));
            fs::write(&path, text).expect("write");
        };

        let failure = rewire_client(&path, &mut client_writes).expect_err("never settles");

        assert_eq!(n, ATTEMPTS);
        assert!(
            failure.message.contains("kept changing"),
            "{}",
            failure.message
        );
        assert_eq!(failure.code, codes::FILE_CHANGED);
        let json: Value = serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
        assert_ne!(json["mcpServers"], entry(), "it was rewired anyway");
    }

    /// `init`, then the client writes elsewhere in the file: undo puts the
    /// original servers back, byte for byte, and keeps the client's write.
    #[test]
    fn con_002_undo_restores_the_servers_and_keeps_later_changes() {
        let (dir, path) = client(CLIENT);
        let backup = dir.path().join("backup.json");
        fs::write(&backup, CLIENT).expect("backup");
        rewire_v2(&path);
        let later = fs::read_to_string(&path)
            .expect("read")
            .replace("\"numStartups\": 3", "\"numStartups\": 9");
        fs::write(&path, &later).expect("the client writes");
        let change = Changed {
            file: path.clone(),
            backup,
            sections: sections_of(CLIENT)
                .into_iter()
                .map(|(keys, _)| Section {
                    keys,
                    written: section_hash(&entry()),
                    removed: BTreeSet::new(),
                })
                .collect(),
            splice: None,
        };

        let Some(Undo::Restore(originals)) = plan_undo(&change).expect("plan") else {
            panic!("the sections hold what init wrote");
        };
        restore(&change, &originals, &mut || {}).expect("restored");

        assert_eq!(
            fs::read_to_string(&path).expect("read"),
            CLIENT.replace("\"numStartups\": 3", "\"numStartups\": 9")
        );
    }

    #[test]
    fn con_002_undo_refuses_when_the_servers_changed_since_init() {
        let (dir, path) = client(CLIENT);
        let backup = dir.path().join("backup.json");
        fs::write(&backup, CLIENT).expect("backup");
        rewire_v2(&path);
        let edited =
            fs::read_to_string(&path)
                .expect("read")
                .replacen("\"callgate\"", "\"mine\"", 1);
        fs::write(&path, &edited).expect("the user edits the servers");
        let change = Changed {
            file: path.clone(),
            backup,
            sections: sections_of(CLIENT)
                .into_iter()
                .map(|(keys, _)| Section {
                    keys,
                    written: section_hash(&entry()),
                    removed: BTreeSet::new(),
                })
                .collect(),
            splice: None,
        };

        assert!(plan_undo(&change).expect("plan").is_none());
        assert_eq!(fs::read_to_string(&path).expect("read"), edited);
    }

    #[test]
    fn con_002_the_undo_record_round_trips() {
        let text = br#"{"version": 2, "files": [{"file": "/a", "backup": "/a.bak",
            "sections": [{"keys": ["projects", "/p", "mcpServers"], "written": "ab12"}]}]}"#;
        let changed = parse_undo(text).expect("valid");
        assert_eq!(changed[0].file, PathBuf::from("/a"));
        assert_eq!(
            changed[0].sections[0].keys,
            ["projects", "/p", "mcpServers"]
        );
        assert_eq!(changed[0].sections[0].written, "ab12");
        assert!(parse_undo(br#"{"version": 1, "files": []}"#).is_none());
        assert!(parse_undo(b"not json").is_none());
    }
}
