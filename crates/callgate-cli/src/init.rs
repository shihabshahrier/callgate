//! `callgate init` (CON-002, #17): imports the MCP servers that Claude Code
//! and Cursor are configured with into a new `callgate.toml`, moves the
//! literal secrets in their configs into the secret store, and rewires each
//! client config to one callgate entry, after a private backup that
//! `callgate init --undo` restores byte for byte.
//!
//! Client configs are untrusted input: each file is read with a size limit
//! and parsed strictly, and every server entry is checked before anything is
//! written. Nothing changes unless the whole import can be done. Values from
//! `env` and headers are treated as secrets and never printed.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use callgate::config;
use callgate::secrets::{
    EnvStore, ExposeSecret, FileStore, MIN_SECRET_CHARS, SecretName, SecretStore, SecretString,
    env_var_name,
};
use serde_json::{Map, Value, json};

use crate::block_on;

/// The largest client config read (`~/.claude.json` keeps history too).
const MAX_CLIENT_FILE: u64 = 64 * 1024 * 1024;
/// The most servers one `mcpServers` object may hold.
const MAX_SERVERS: usize = 1000;
/// The longest command, argument, URL or value accepted from a client.
const MAX_TEXT: usize = 64 * 1024;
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

/// A client callgate imports from (Phase 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client {
    ClaudeCode,
    Cursor,
}

impl Client {
    pub fn parse(flag: &str) -> Option<Client> {
        match flag {
            "claude-code" => Some(Client::ClaudeCode),
            "cursor" => Some(Client::Cursor),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Client::ClaudeCode => "Claude Code",
            Client::Cursor => "Cursor",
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

/// Why `init` stopped; printed as `callgate init: error: …`, exit 1.
struct Failure(String);

impl<T: Into<String>> From<T> for Failure {
    fn from(message: T) -> Self {
        Failure(message.into())
    }
}

/// `callgate init`.
pub fn run(options: &Options) -> ExitCode {
    let result = if options.undo {
        undo()
    } else {
        import(options)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(message)) => {
            eprintln!("callgate init: error: {message}");
            ExitCode::FAILURE
        }
    }
}

// --- reading the clients ---------------------------------------------------------

/// An `mcpServers` object in a client file: its path of object keys, and
/// its scope as the client calls it.
type Place = (Vec<String>, &'static str);

/// One client config file that has servers to import.
struct ClientFile {
    client: Client,
    path: PathBuf,
    /// The file as read, for the backup.
    bytes: Vec<u8>,
    json: Value,
    /// The `mcpServers` objects imported from, as paths of object keys.
    places: Vec<Place>,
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

enum Transport {
    Stdio {
        command: String,
        args: Vec<String>,
        env: Vec<(String, Setting)>,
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
    Literal(String),
}

/// The files `init` looks at, in order, for `client`.
fn candidates(client: Client, home: &Path, project: &Path) -> Vec<(PathBuf, Vec<Place>)> {
    let top = vec!["mcpServers".to_owned()];
    match client {
        Client::ClaudeCode => {
            let mut user = vec![(top.clone(), "user scope")];
            // Claude Code keys local-scope servers by the project directory.
            let mut keys = vec![project.display().to_string()];
            if let Ok(canonical) = project.canonicalize() {
                let canonical = canonical.display().to_string();
                if !keys.contains(&canonical) {
                    keys.push(canonical);
                }
            }
            for key in keys {
                user.push((
                    vec!["projects".to_owned(), key, "mcpServers".to_owned()],
                    "local scope",
                ));
            }
            vec![
                (home.join(".claude.json"), user),
                (project.join(".mcp.json"), vec![(top, "project scope")]),
            ]
        }
        Client::Cursor => vec![
            (
                home.join(".cursor").join("mcp.json"),
                vec![(top.clone(), "global")],
            ),
            (
                project.join(".cursor").join("mcp.json"),
                vec![(top, "project")],
            ),
        ],
    }
}

/// The client file at `path`, or `None` when it does not exist.
fn read_client_file(path: &Path) -> Result<Option<(Vec<u8>, Value)>, Failure> {
    let shown = path.display();
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot read {shown}: {error}").into()),
    };
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot read {shown}: {error}"))?;
    if !metadata.is_file() {
        return Err(format!("{shown} is not a regular file").into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_CLIENT_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {shown}: {error}"))?;
    if bytes.len() as u64 > MAX_CLIENT_FILE {
        return Err(format!("{shown} is larger than 64 MiB").into());
    }
    // The parser's message names a line and column, never a value.
    let json = serde_json::from_slice(&bytes).map_err(|error| {
        format!(
            "{shown} is not valid JSON (line {}, column {})",
            error.line(),
            error.column()
        )
    })?;
    Ok(Some((bytes, json)))
}

/// The object at `keys` inside `json`.
fn object_at<'a>(json: &'a Value, keys: &[String]) -> Option<&'a Map<String, Value>> {
    keys.iter()
        .try_fold(json, |value, key| value.get(key))
        .and_then(Value::as_object)
}

/// Whether `entry` is the one `init` writes: this callgate, `serve --stdio`.
fn is_callgate_entry(entry: &Value) -> bool {
    let Some(command) = entry.get("command").and_then(Value::as_str) else {
        return false;
    };
    // The last part of the path, with `/` or `\` (a config written on Windows).
    let file = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let named_callgate = file == "callgate" || file.eq_ignore_ascii_case("callgate.exe");
    named_callgate && entry.get("args") == Some(&json!(["serve", "--stdio"]))
}

/// `${VAR}` and `${VAR:-default}` in `text` replaced from the environment, as
/// Claude Code does. An unset variable without a default stops the import.
fn expand(text: &str, server: &str, what: &str) -> Result<String, Failure> {
    expand_with(text, server, what, &|name| std::env::var(name).ok())
}

/// [`expand`] with `lookup` for the environment.
fn expand_with(
    text: &str,
    server: &str,
    what: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String, Failure> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let inner = &after[..end];
        let (variable, default) = match inner.split_once(":-") {
            Some((variable, default)) => (variable, Some(default)),
            None => (inner, None),
        };
        if !is_env_name(variable) {
            out.push_str(&rest[start..start + 2 + end + 1]);
        } else {
            match lookup(variable).filter(|value| !value.is_empty()) {
                Some(value) => out.push_str(&value),
                None => match default {
                    Some(default) => out.push_str(default),
                    None => {
                        return Err(format!(
                            "server `{server}` refers to the variable `{variable}` in its {what}, \
                             which is not set; set it and run `callgate init` again"
                        )
                        .into());
                    }
                },
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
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
        Some(Value::String(_)) => {
            Err(format!("`{key}` of server `{server}` is longer than 64 KiB").into())
        }
        Some(_) => Err(format!("`{key}` of server `{server}` is not a string").into()),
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
                _ => Err(format!(
                    "`{key}.{name}` of server `{server}` is not a string of at most 64 KiB"
                )
                .into()),
            })
            .collect(),
        Some(_) => Err(format!(
            "`{key}` of server `{server}` is not an object of at most 256 strings"
        )
        .into()),
    }
}

/// What the client files hold.
struct Clients {
    /// The files with servers to import.
    files: Vec<ClientFile>,
    servers: Vec<Server>,
    /// Every file looked at, for "nothing to import".
    looked_at: Vec<PathBuf>,
}

/// The servers of every client file, and the files they came from.
fn read_clients(options: &Options, home: &Path, project: &Path) -> Result<Clients, Failure> {
    let clients = match options.client {
        Some(client) => vec![client],
        None => vec![Client::ClaudeCode, Client::Cursor],
    };
    let mut files = Vec::new();
    let mut servers = Vec::new();
    let mut looked_at = Vec::new();
    let mut names = Names::default();
    let mut secret_names = Names::default();
    for client in clients {
        for (path, places) in candidates(client, home, project) {
            looked_at.push(path.clone());
            let Some((bytes, json)) = read_client_file(&path)? else {
                continue;
            };
            let mut used = Vec::new();
            for (keys, scope) in places {
                let Some(map) = object_at(&json, &keys) else {
                    continue;
                };
                if map.len() > MAX_SERVERS {
                    return Err(
                        format!("{} has more than {MAX_SERVERS} servers", path.display()).into(),
                    );
                }
                let mut any = false;
                for (original, entry) in map {
                    if is_callgate_entry(entry) {
                        continue;
                    }
                    any = true;
                    let name = names.claim(&server_name(original));
                    let transport = transport(original, &name, entry, &mut secret_names)?;
                    servers.push(Server {
                        file: files.len(),
                        scope,
                        original: original.clone(),
                        name,
                        transport,
                    });
                }
                if any {
                    used.push((keys, scope));
                }
            }
            if !used.is_empty() {
                files.push(ClientFile {
                    client,
                    path,
                    bytes,
                    json,
                    places: used,
                });
            }
        }
    }
    Ok(Clients {
        files,
        servers,
        looked_at,
    })
}

/// One server entry, checked, with its secrets named.
fn transport(
    original: &str,
    name: &str,
    entry: &Value,
    secrets: &mut Names,
) -> Result<Transport, Failure> {
    let shown = original;
    let Some(entry) = entry.as_object() else {
        return Err(format!("server `{shown}` is not an object").into());
    };
    let kind = string(entry, "type", shown)?;
    let url = string(entry, "url", shown)?;
    let http = match kind {
        None => url.is_some(),
        Some("stdio") => false,
        Some("http" | "streamable-http" | "streamableHttp" | "sse") => true,
        Some(other) => {
            return Err(format!(
                "server `{shown}` has the type `{other}`, which callgate cannot import"
            )
            .into());
        }
    };
    let secret = |key: &str, value: String, secrets: &mut Names| -> Result<Setting, Failure> {
        if value.chars().count() < MIN_SECRET_CHARS {
            return Ok(Setting::Literal(value));
        }
        let text = secrets.claim(&secret_base(name, key));
        let name =
            SecretName::parse(&text).map_err(|error| format!("server `{shown}`: {error}"))?;
        Ok(Setting::Secret {
            name,
            value: SecretString::from(value),
        })
    };
    if http {
        let Some(url) = url else {
            return Err(format!("server `{shown}` is an HTTP server without a `url`").into());
        };
        if url.contains("${") {
            return Err(format!(
                "the `url` of server `{shown}` refers to a variable; callgate.toml keeps no \
                 environment values outside secrets, so pass it in a header instead"
            )
            .into());
        }
        let mut auth = None;
        let mut headers = Vec::new();
        let mut seen = BTreeSet::new();
        for (header, value) in string_map(entry, "headers", shown)? {
            let lower = header.to_ascii_lowercase();
            if !is_http_token(header) || RESERVED_HEADERS.contains(&lower.as_str()) {
                return Err(format!(
                    "server `{shown}` sends the header {header:?}, which callgate.toml cannot \
                     hold: it is not an HTTP header name, or callgate or the MCP transport \
                     sets it itself"
                )
                .into());
            }
            if !seen.insert(lower) {
                return Err(format!("server `{shown}` sends the header `{header}` twice").into());
            }
            let value = expand(value, shown, &format!("header `{header}`"))?;
            // Every header value is a secret (#17); the store keeps none this short.
            let short = |what: &str| -> Failure {
                format!("{what} of server `{shown}` is shorter than {MIN_SECRET_CHARS} characters")
                    .into()
            };
            let bearer = header
                .eq_ignore_ascii_case("authorization")
                .then(|| bearer_token(&value))
                .flatten();
            if let Some(token) = bearer {
                // `auth` sends `Bearer ` itself, so the store holds the token alone.
                if token.chars().count() < MIN_SECRET_CHARS {
                    return Err(short("the bearer token"));
                }
                auth = Some(secret("authorization", token, secrets)?);
            } else {
                if value.chars().count() < MIN_SECRET_CHARS {
                    return Err(short(&format!("the header `{header}`")));
                }
                headers.push((header.to_owned(), secret(header, value, secrets)?));
            }
        }
        return Ok(Transport::Http {
            url: url.to_owned(),
            legacy_sse: kind == Some("sse"),
            auth,
            headers,
        });
    }
    let Some(command) = string(entry, "command", shown)? else {
        return Err(format!("server `{shown}` has neither `command` nor `url`").into());
    };
    let command = expand(command, shown, "command")?;
    if command.is_empty() {
        return Err(format!("server `{shown}` has an empty `command`").into());
    }
    let args = match entry.get("args") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) if items.len() <= 256 => items
            .iter()
            .map(|item| match item {
                Value::String(text) if text.len() <= MAX_TEXT => expand(text, shown, "args"),
                _ => Err(format!(
                    "an argument of server `{shown}` is not a string of at most 64 KiB"
                )
                .into()),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => {
            return Err(
                format!("`args` of server `{shown}` is not a list of at most 256 strings").into(),
            );
        }
    };
    let mut env = Vec::new();
    for (key, value) in string_map(entry, "env", shown)? {
        if !is_env_name(key) {
            return Err(format!(
                "server `{shown}` sets the environment variable `{key}`, which is not a valid name"
            )
            .into());
        }
        let value = expand(value, shown, &format!("environment variable `{key}`"))?;
        env.push((key.to_owned(), secret(key, value, secrets)?));
    }
    Ok(Transport::Stdio { command, args, env })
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

/// Names already used, compared without case, so `a` and `A` do not both appear.
#[derive(Default)]
struct Names(BTreeSet<String>);

impl Names {
    /// `base`, or `base-2`, `base-3` and so on, whichever is free.
    fn claim(&mut self, base: &str) -> String {
        let mut n = 1;
        loop {
            let candidate = if n == 1 {
                base.to_owned()
            } else {
                let suffix = format!("-{n}");
                let mut stem = base.to_owned();
                stem.truncate(MAX_NAME - suffix.len());
                format!("{stem}{suffix}")
            };
            if self.0.insert(candidate.to_lowercase()) {
                return candidate;
            }
            n += 1;
        }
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

fn import(options: &Options) -> Result<(), Failure> {
    let home = home_dir().ok_or("the home directory is not known (HOME is not set)")?;
    let project = std::env::current_dir()
        .map_err(|error| format!("cannot read the current directory: {error}"))?;
    let Clients {
        mut files,
        servers,
        looked_at,
    } = read_clients(options, &home, &project)?;
    if servers.is_empty() {
        let mut message =
            "nothing to import: no Claude Code or Cursor server outside callgate in ".to_owned();
        message.push_str(
            &looked_at
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
        );
        return Err(message.into());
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
    let config_text = render_config(&files, &servers, options.store);

    print_plan(&files, &servers);
    for server in &servers {
        if let Transport::Http {
            legacy_sse: true, ..
        } = server.transport
        {
            println!(
                "warning: server `{}` uses legacy SSE, which callgate does not support; it is \
                 imported as Streamable HTTP and connects only if the server also speaks that",
                server.name
            );
        }
    }
    if options.dry_run {
        if !secrets.is_empty() {
            println!(
                "would store {} secret(s) in the `{}` store: {}",
                secrets.len(),
                options.store.backend(),
                secret_names(&secrets)
            );
        }
        println!("would write: {}", config_path.display());
        for file in &files {
            println!("would change: {} (after a backup)", file.path.display());
        }
        return Ok(());
    }

    if config_path.exists() {
        return Err(format!(
            "{} exists; callgate init writes a new config and never merges into one; move it \
             away or pass --config <another file>",
            config_path.display()
        )
        .into());
    }
    let stored = store_secrets(options.store, &config_text, &secrets)?;
    if let Err(error) = write_new(&config_path, config_text.as_bytes(), None) {
        forget(&stored);
        return Err(format!("cannot write {}: {error}", config_path.display()).into());
    }
    println!("wrote: {}", config_path.display());
    if !secrets.is_empty() {
        let verb = if options.store == Store::Keychain {
            "stored"
        } else {
            "uses"
        };
        println!(
            "{verb} {} secret(s) in the `{}` store: {}",
            secrets.len(),
            options.store.backend(),
            secret_names(&secrets)
        );
    }
    rewire(&mut files)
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
            Setting::Literal(_) => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Per file and scope, each server with its transport, and which of its
/// values became secrets and which stayed literal, by name only (#17).
fn print_plan(files: &[ClientFile], servers: &[Server]) {
    for (index, file) in files.iter().enumerate() {
        for (_, scope) in &file.places {
            println!(
                "{} ({scope}), {}:",
                file.client.label(),
                file.path.display()
            );
            for server in servers
                .iter()
                .filter(|s| s.file == index && s.scope == *scope)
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
                println!("{line}");
            }
        }
    }
}

/// Makes sure every secret is in `store`: stores them in the keychain, or,
/// for `env` and `file`, says what to add and stops when one is missing.
/// The names stored, so a later failure can remove them.
fn store_secrets(
    store: Store,
    config_text: &str,
    secrets: &[&Setting],
) -> Result<Vec<SecretName>, Failure> {
    let settings = config::secrets_settings(config_text.as_bytes());
    let wanted: Vec<(&SecretName, &SecretString)> = secrets
        .iter()
        .filter_map(|setting| match setting {
            Setting::Secret { name, value } => Some((name, value)),
            Setting::Literal(_) => None,
        })
        .collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    match store {
        Store::Env => {
            let env = EnvStore::from_process();
            let missing: Vec<String> = wanted
                .iter()
                .filter(|(name, _)| block_on(env.get(name, None)).is_err())
                .map(|(name, _)| env_var_name(name))
                .collect();
            if missing.is_empty() {
                return Ok(Vec::new());
            }
            let mut message =
                "the `env` store needs these variables; export them (with the values from \
                               your client config) and run `callgate init --secrets env` again:"
                    .to_owned();
            for variable in missing {
                let _ = write!(message, "\n  export {variable}=…");
            }
            Err(message.into())
        }
        Store::File => {
            let path = settings
                .file
                .ok_or("the `file` store's default file is in the user config directory, and none was found")?;
            let present: Vec<bool> = match FileStore::open(&path) {
                Ok(file) => wanted
                    .iter()
                    .map(|(name, _)| block_on(file.get(name, None)).is_ok())
                    .collect(),
                Err(error) if error.code() == "unreadable_file" && !path.exists() => {
                    vec![false; wanted.len()]
                }
                Err(error) => return Err(error.to_string().into()),
            };
            let missing: Vec<&SecretName> = wanted
                .iter()
                .zip(&present)
                .filter(|(_, present)| !**present)
                .map(|((name, _), _)| *name)
                .collect();
            if missing.is_empty() {
                return Ok(Vec::new());
            }
            let mut message = format!(
                "the `file` store needs these lines in {} (with the values from your client \
                 config; the file must be readable only by you, `chmod 600`), then run \
                 `callgate init --secrets file` again:",
                path.display()
            );
            for name in missing {
                let _ = write!(message, "\n  {name} = \"…\"");
            }
            Err(message.into())
        }
        Store::Keychain => {
            let backend = callgate::secrets::open(&settings).map_err(|error| error.to_string())?;
            let keychain = backend.store();
            let mut stored = Vec::new();
            for (name, value) in wanted {
                let value = SecretString::from(value.expose_secret().to_owned());
                if let Err(error) = block_on(keychain.put(name, None, value)) {
                    for name in &stored {
                        let _ = block_on(keychain.delete(name, None));
                    }
                    return Err(error.to_string().into());
                }
                stored.push(name.clone());
            }
            Ok(stored)
        }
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
            file.path.display(),
            file.client.label()
        );
    }
    text.push_str(
        "# There are no rules yet, so the gate denies every tool call. Add [[rule]]\n\
         # entries to allow what agents may do; `callgate check` validates the file.\n\
         version = 1\n\n[secrets]\n",
    );
    let _ = writeln!(text, "backend = {}", toml_string(store.backend()));
    for server in servers {
        let _ = writeln!(text, "\n[server.{}]", server.name);
        match &server.transport {
            Transport::Stdio { command, args, env } => {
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
        Setting::Secret { name, .. } => format!("secret:{name}"),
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

/// One file `init` changed: where its backup is and the mode it had.
struct Changed {
    file: PathBuf,
    backup: PathBuf,
    mode: u32,
}

/// Backs up every client file, records the backups for `--undo`, then points
/// each imported `mcpServers` object at callgate.
fn rewire(files: &mut [ClientFile]) -> Result<(), Failure> {
    let exe = std::env::current_exe()
        .map_err(|error| format!("cannot find this callgate binary: {error}"))?;
    let stamp = utc_stamp(SystemTime::now());
    let mut changed = Vec::new();
    for file in files.iter() {
        let backup = backup_path(&file.path, &stamp);
        write_new(&backup, &file.bytes, Some(0o600))
            .map_err(|error| format!("cannot write the backup {}: {error}", backup.display()))?;
        changed.push(Changed {
            file: file.path.clone(),
            backup,
            mode: mode_of(&file.path),
        });
    }
    save_undo(&changed)?;
    for file in files.iter_mut() {
        let entry = json!({
            "callgate": {"command": exe.display().to_string(), "args": ["serve", "--stdio"]}
        });
        for (keys, _) in &file.places {
            set_at(&mut file.json, keys, entry.clone());
        }
        let mut bytes = serde_json::to_vec_pretty(&file.json).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        let target = fs::canonicalize(&file.path).unwrap_or_else(|_| file.path.clone());
        replace(&target, &bytes, mode_of(&file.path)).map_err(|error| {
            format!(
                "cannot rewrite {}: {error}; `callgate init --undo` restores every file changed so far",
                file.path.display()
            )
        })?;
    }
    for change in &changed {
        println!(
            "rewired: {} (backup: {})",
            change.file.display(),
            change.backup.display()
        );
    }
    println!(
        "Each backup is the original file, with any literal tokens or secrets it held, so it is \
         readable only by you (mode 600). `callgate init --undo` restores the files and deletes \
         the backups; delete them yourself once you no longer need them."
    );
    Ok(())
}

fn set_at(json: &mut Value, keys: &[String], value: Value) {
    let mut target = json;
    for key in keys {
        target = &mut target[key.as_str()];
    }
    *target = value;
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
    let record = undo_record().ok_or("no user data directory is known to record the backups in")?;
    let files: Vec<Value> = changed
        .iter()
        .map(|change| {
            json!({
                "file": change.file.display().to_string(),
                "backup": change.backup.display().to_string(),
                "mode": change.mode,
            })
        })
        .collect();
    let mut bytes = serde_json::to_vec_pretty(&json!({"version": 1, "files": files}))
        .map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    let dir = record.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir).map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    replace(&record, &bytes, 0o600)
        .map_err(|error| format!("cannot write {}: {error}", record.display()).into())
}

/// `callgate init --undo`: restores each file the last import changed from
/// its backup, then deletes the backups and the record. `callgate.toml` stays.
fn undo() -> Result<(), Failure> {
    let record = undo_record().ok_or("no user data directory is known")?;
    let text = match fs::read(&record) {
        Ok(bytes) if bytes.len() <= 1024 * 1024 => bytes,
        Ok(_) => return Err(format!("{} is larger than 1 MiB", record.display()).into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(
                "nothing to undo: no `callgate init` has changed a client config here".into(),
            );
        }
        Err(error) => return Err(format!("cannot read {}: {error}", record.display()).into()),
    };
    let changed = parse_undo(&text)
        .ok_or_else(|| format!("{} is not a record `callgate init` wrote", record.display()))?;
    let mut failed = Vec::new();
    for change in &changed {
        let restored = fs::read(&change.backup).and_then(|bytes| {
            let target = fs::canonicalize(&change.file).unwrap_or_else(|_| change.file.clone());
            replace(&target, &bytes, change.mode)
        });
        match restored {
            Ok(()) => {
                let _ = fs::remove_file(&change.backup);
                println!(
                    "restored: {} (from {})",
                    change.file.display(),
                    change.backup.display()
                );
            }
            Err(error) => failed.push(format!(
                "{} from {}: {error}",
                change.file.display(),
                change.backup.display()
            )),
        }
    }
    if !failed.is_empty() {
        return Err(format!("could not restore {}", failed.join("; ")).into());
    }
    let _ = fs::remove_file(&record);
    println!("callgate.toml is left as it is.");
    Ok(())
}

fn parse_undo(bytes: &[u8]) -> Option<Vec<Changed>> {
    let record: Value = serde_json::from_slice(bytes).ok()?;
    if record.get("version")? != &json!(1) {
        return None;
    }
    record
        .get("files")?
        .as_array()?
        .iter()
        .map(|entry| {
            Some(Changed {
                file: PathBuf::from(entry.get("file")?.as_str()?),
                backup: PathBuf::from(entry.get("backup")?.as_str()?),
                mode: u32::try_from(entry.get("mode")?.as_u64()?).ok()? & 0o7777,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let Err(Failure(message)) = expand_with("${UNSET}", "shop", "env", &lookup) else {
            panic!("an unset variable expanded");
        };
        assert!(
            message.contains("UNSET") && message.contains("shop"),
            "{message}"
        );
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

    #[test]
    fn con_002_client_entries_are_checked_strictly() {
        let mut secrets = Names::default();
        let refused = |entry: Value| {
            let mut secrets = Names::default();
            match transport("s", "s", &entry, &mut secrets) {
                Err(Failure(message)) => message,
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

    #[test]
    fn con_002_the_undo_record_round_trips() {
        let text = br#"{"version": 1, "files": [{"file": "/a", "backup": "/a.bak", "mode": 420}]}"#;
        let changed = parse_undo(text).expect("valid");
        assert_eq!(changed[0].file, PathBuf::from("/a"));
        assert_eq!(changed[0].mode, 0o644);
        assert!(parse_undo(br#"{"version": 2, "files": []}"#).is_none());
        assert!(parse_undo(b"not json").is_none());
    }
}
