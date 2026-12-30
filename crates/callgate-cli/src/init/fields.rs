//! How each client's server entries are read (CON-002, #17): its
//! variables, and its fields beyond those every client shares. A field that
//! changes how a server starts, or that confined it, and that callgate
//! cannot keep stops the import, naming the server and the field; a field
//! that limits the model's tools is not imported and is named in a
//! warning; the client's own handling (timeouts, `dev`) is left out
//! silently (8111388586).

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::{Path, PathBuf};

use callgate::secrets::{ExposeSecret, MIN_SECRET_CHARS, SecretName, SecretString};
use serde_json::{Map, Value};

use super::{
    Failure, Names, RESERVED_HEADERS, Setting, Transport, Unfilled, bearer_token, expand_into,
    expand_within, is_env_name, is_http_token, secret_base, string, string_map,
};

/// A text value of an entry, its variables expanded.
pub(super) enum Text {
    Plain(String),
    /// A VS Code input, `${input:<id>}`: a value the editor asks for, so
    /// none is in the file.
    Input(String),
    /// A goose value that names `env_keys` entries, whose values goose
    /// keeps itself: the text as written, and those names.
    Keys {
        text: String,
        keys: Vec<String>,
    },
}

/// The text the variables of one client file expand to, counted as it is
/// built: a field at most 64 KiB (`MAX_TEXT`), the file in all at most a
/// client file's bound, 64 MiB, so the text never grows past either before
/// `init` refuses it. A refusal names the file, when it is known, and the
/// field, never the value.
pub(super) struct Expansion<'a> {
    file: Option<&'a Path>,
    bytes: std::cell::Cell<u64>,
}

impl<'a> Expansion<'a> {
    pub(super) fn new(file: Option<&'a Path>) -> Self {
        Expansion {
            file,
            bytes: std::cell::Cell::new(0),
        }
    }

    /// `piece` added to `out`, the expanded `what` of server `server`; or,
    /// when `out` would pass the field's bound or the file's text its own,
    /// the refusal, before anything is added.
    pub(super) fn push(
        &self,
        out: &mut String,
        piece: &str,
        server: &str,
        what: &str,
    ) -> Result<(), Failure> {
        // The file's path is written only into a refusal: a piece that is
        // added costs no allocation for it.
        let file = || {
            self.file
                .map(|file| format!(" in {}", file.display()))
                .unwrap_or_default()
        };
        if out.len().saturating_add(piece.len()) > super::MAX_TEXT {
            let file = file();
            return Err(Failure::server(format!(
                "`{what}` of server `{server}`{file} comes to more than 64 KiB once its variables \
                 are expanded, so callgate init left the file as it is"
            )));
        }
        let total = self
            .bytes
            .get()
            .saturating_add(u64::try_from(piece.len()).unwrap_or(u64::MAX));
        if total > super::MAX_CLIENT_FILE {
            let file = file();
            return Err(Failure::client_file(format!(
                "the text the variables of the servers{file} expand to comes to more than 64 MiB, \
                 the bound of a client file, so callgate init left the file as it is"
            )));
        }
        self.bytes.set(total);
        out.push_str(piece);
        Ok(())
    }
}

/// How a client's text values are expanded.
pub(super) trait Variables {
    /// `text`, the `what` of server `server`, expanded, its text counted
    /// against `expansion`. `whole` is set for an env or header value, where
    /// a VS Code input may be the whole value.
    fn expand_in(
        &self,
        text: &str,
        server: &str,
        what: &str,
        whole: bool,
        expansion: &Expansion<'_>,
    ) -> Result<Text, Failure>;

    /// `text` expanded on its own, as one field of a file of its own.
    fn expand(&self, text: &str, server: &str, what: &str, whole: bool) -> Result<Text, Failure> {
        self.expand_in(text, server, what, whole, &Expansion::new(None))
    }

    /// Whether `url` refers to a variable, which `callgate.toml` cannot
    /// keep in a URL.
    fn in_url(&self, url: &str) -> bool {
        url.contains("${")
    }
}

/// The environment, as `init` reads it.
pub(super) type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Claude Code's variables, which Cursor and Claude Desktop share:
/// `${VAR}` and `${VAR:-default}`.
pub(super) struct Claude<'a>(pub(super) Lookup<'a>);

impl Variables for Claude<'_> {
    fn expand_in(
        &self,
        text: &str,
        server: &str,
        what: &str,
        _whole: bool,
        expansion: &Expansion<'_>,
    ) -> Result<Text, Failure> {
        expand_within(text, server, what, self.0, expansion).map(Text::Plain)
    }
}

/// A client's variables with the [`Expansion`] of the file being read:
/// every field of the file is counted against it.
pub(super) struct InFile<'a> {
    pub(super) variables: &'a dyn Variables,
    pub(super) expansion: &'a Expansion<'a>,
}

impl Variables for InFile<'_> {
    fn expand_in(
        &self,
        text: &str,
        server: &str,
        what: &str,
        whole: bool,
        _expansion: &Expansion<'_>,
    ) -> Result<Text, Failure> {
        self.variables
            .expand_in(text, server, what, whole, self.expansion)
    }

    fn expand(&self, text: &str, server: &str, what: &str, whole: bool) -> Result<Text, Failure> {
        self.variables
            .expand_in(text, server, what, whole, self.expansion)
    }

    fn in_url(&self, url: &str) -> bool {
        self.variables.in_url(url)
    }
}

/// VS Code's variables, expanded as `init` runs (answer 2 of 8109468138):
/// `${workspaceFolder}` (only in the workspace's own file), `${userHome}`,
/// `${env:VAR}`, and `${input:<id>}` as a whole env or header value. Any
/// other variable stops the import. A variable is never looked up as an
/// environment variable.
pub(super) struct Vscode<'a> {
    /// The directory that holds `.vscode`, for the workspace's file.
    pub(super) workspace: Option<PathBuf>,
    pub(super) home: PathBuf,
    pub(super) lookup: Lookup<'a>,
}

impl Variables for Vscode<'_> {
    fn expand_in(
        &self,
        text: &str,
        server: &str,
        what: &str,
        whole: bool,
        expansion: &Expansion<'_>,
    ) -> Result<Text, Failure> {
        let mut out = String::new();
        let mut rest = text;
        while let Some(start) = rest.find("${") {
            expansion.push(&mut out, &rest[..start], server, what)?;
            let after = &rest[start + 2..];
            let Some(end) = after.find('}') else {
                expansion.push(&mut out, &rest[start..], server, what)?;
                return Ok(Text::Plain(out));
            };
            let inner = &after[..end];
            if let Some(id) = inner.strip_prefix("input:") {
                if whole && text.len() == inner.len() + 3 {
                    return Ok(Text::Input(id.to_owned()));
                }
                return Err(Failure::server(format!(
                    "server `{server}` uses `${{{inner}}}` in its {what}; callgate takes a VS Code \
                     input only as the whole value of an env variable or a header, which becomes \
                     a secret to add"
                )));
            }
            if inner == "workspaceFolder" {
                let Some(workspace) = &self.workspace else {
                    return Err(Failure::server(format!(
                        "server `{server}` uses `${{workspaceFolder}}` in its {what}, which has a \
                         value only in a workspace's .vscode/mcp.json"
                    )));
                };
                expansion.push(&mut out, &workspace.display().to_string(), server, what)?;
            } else if inner == "userHome" {
                expansion.push(&mut out, &self.home.display().to_string(), server, what)?;
            } else if let Some(variable) = inner.strip_prefix("env:") {
                match (self.lookup)(variable).filter(|value| !value.is_empty()) {
                    Some(value) => expansion.push(&mut out, &value, server, what)?,
                    None => {
                        return Err(Failure::server(format!(
                            "server `{server}` refers to the variable `{variable}` in its {what} \
                             (`${{env:{variable}}}`), which is not set; set it and run `callgate \
                             init` again"
                        )));
                    }
                }
            } else {
                return Err(Failure::server(format!(
                    "server `{server}` uses the variable `${{{inner}}}` in its {what}, which \
                     callgate cannot expand when it imports"
                )));
            }
            rest = &after[end + 1..];
        }
        expansion.push(&mut out, rest, server, what)?;
        Ok(Text::Plain(out))
    }
}

/// The Copilot harness's variables, as its page gives them: Claude Code's
/// `${VAR}` and `${VAR:-default}`, and a bare `$NAME` for names that start
/// `COPILOT_MCP_` (note 1 of 8112692341). Any other bare `$NAME`, a shell's
/// `$HOME`, is kept as written.
pub(super) struct Copilot<'a>(pub(super) Lookup<'a>);

/// A bare reference's name, after its `$`.
const COPILOT_PREFIX: &str = "COPILOT_MCP_";

impl Variables for Copilot<'_> {
    fn expand_in(
        &self,
        text: &str,
        server: &str,
        what: &str,
        _whole: bool,
        expansion: &Expansion<'_>,
    ) -> Result<Text, Failure> {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find('$') {
            expansion.push(&mut out, &rest[..at], server, what)?;
            let after = &rest[at..];
            if after.starts_with("${") {
                let Some(end) = after.find('}') else {
                    expansion.push(&mut out, after, server, what)?;
                    return Ok(Text::Plain(out));
                };
                expand_into(&mut out, &after[..=end], server, what, self.0, expansion)?;
                rest = &after[end + 1..];
                continue;
            }
            let name_len = after[1..]
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len() - 1);
            let name = &after[1..1 + name_len];
            if name.starts_with(COPILOT_PREFIX) {
                let Some(value) = (self.0)(name).filter(|value| !value.is_empty()) else {
                    return Err(Failure::server(format!(
                        "server `{server}` refers to the variable `{name}` in its {what}, which \
                         is not set; set it and run `callgate init` again"
                    )));
                };
                expansion.push(&mut out, &value, server, what)?;
                rest = &after[1 + name_len..];
            } else {
                expansion.push(&mut out, "$", server, what)?;
                rest = &after[1..];
            }
        }
        expansion.push(&mut out, rest, server, what)?;
        Ok(Text::Plain(out))
    }

    fn in_url(&self, url: &str) -> bool {
        url.contains("${") || url.contains(&format!("${COPILOT_PREFIX}"))
    }
}

/// An entry's transport, and what `init` warns about it.
pub(super) struct Read {
    pub(super) transport: Transport,
    pub(super) warnings: Vec<String>,
}

/// The type names a client gives its transports.
#[derive(Clone, Copy)]
pub(super) struct Types {
    /// The Copilot harness's `local`, which starts a process as `stdio` does.
    pub(super) local: bool,
}

/// One server entry, checked by the rules every JSON client shares, with
/// `variables` for its text values and `types` for its `type`, and its
/// secrets named. Claude Code, Cursor and Claude Desktop use exactly this.
pub(super) fn transport_with(
    original: &str,
    name: &str,
    entry: &Value,
    secrets: &mut Names,
    variables: &dyn Variables,
    types: Types,
) -> Result<Transport, Failure> {
    let shown = original;
    let Some(entry) = entry.as_object() else {
        return Err(Failure::server(format!(
            "server `{shown}` is not an object"
        )));
    };
    let kind = string(entry, "type", shown)?;
    let url = string(entry, "url", shown)?;
    let http = match kind {
        None => url.is_some(),
        Some("stdio") => false,
        Some("local") if types.local => false,
        Some("http" | "streamable-http" | "streamableHttp" | "sse") => true,
        Some(other) => {
            return Err(Failure::server(format!(
                "server `{shown}` has the type `{other}`, which callgate cannot import"
            )));
        }
    };
    if http {
        let Some(url) = url else {
            return Err(Failure::server(format!(
                "server `{shown}` is an HTTP server without a `url`"
            )));
        };
        if variables.in_url(url) {
            return Err(Failure::server(format!(
                "the `url` of server `{shown}` refers to a variable; callgate.toml keeps no \
                 environment values outside secrets, so pass it in a header instead"
            )));
        }
        let given = string_map(entry, "headers", shown)?;
        check_header_names(shown, given.iter().map(|(header, _)| *header))?;
        let mut headers = Vec::new();
        for (header, value) in given {
            let value = variables.expand(value, shown, &format!("header `{header}`"), true)?;
            headers.push((header.to_owned(), value));
        }
        let (auth, headers) = http_settings(shown, name, headers, secrets)?;
        return Ok(Transport::Http {
            url: url.to_owned(),
            legacy_sse: kind == Some("sse"),
            auth,
            headers,
        });
    }
    let Some(command) = string(entry, "command", shown)? else {
        return Err(Failure::server(format!(
            "server `{shown}` has neither `command` nor `url`"
        )));
    };
    let command = plain(
        variables.expand(command, shown, "command", false)?,
        shown,
        "command",
    )?;
    if command.is_empty() {
        return Err(Failure::server(format!(
            "server `{shown}` has an empty `command`"
        )));
    }
    let args = match entry.get("args") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) if items.len() <= 256 => items
            .iter()
            .map(|item| match item {
                Value::String(text) if text.len() <= super::MAX_TEXT => {
                    plain(variables.expand(text, shown, "args", false)?, shown, "args")
                }
                _ => Err(Failure::server(format!(
                    "an argument of server `{shown}` is not a string of at most 64 KiB"
                ))),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => {
            return Err(Failure::server(format!(
                "`args` of server `{shown}` is not a list of at most 256 strings"
            )));
        }
    };
    let mut env = Vec::new();
    for (key, value) in string_map(entry, "env", shown)? {
        if !is_env_name(key) {
            return Err(Failure::server(format!(
                "server `{shown}` sets the environment variable `{key}`, which is not a valid name"
            )));
        }
        let value =
            variables.expand(value, shown, &format!("environment variable `{key}`"), true)?;
        env.push((key.to_owned(), setting(name, key, value, secrets, shown)?));
    }
    Ok(Transport::Stdio {
        command,
        args,
        env,
        env_inherit: Vec::new(),
    })
}

/// The text of a value that cannot be an input.
fn plain(text: Text, server: &str, what: &str) -> Result<String, Failure> {
    match text {
        Text::Plain(text) => Ok(text),
        Text::Input(id) => Err(Failure::server(format!(
            "server `{server}` uses `${{input:{id}}}` in its {what}; callgate takes a VS Code \
             input only as the whole value of an env variable or a header, which becomes a \
             secret to add"
        ))),
        Text::Keys { keys, .. } => Err(Failure::server(format!(
            "server `{server}` names goose's `env_keys` entry `{}` in its {what}, which \
             callgate.toml cannot hold there",
            keys.join("`, `")
        ))),
    }
}

/// `value` of `key` of server `name` (shown as `shown`): a secret named
/// `<server>-<key>`, a literal too short to be a credential, or, for an
/// input, a secret the store must already hold.
fn setting(
    name: &str,
    key: &str,
    value: Text,
    secrets: &mut Names,
    shown: &str,
) -> Result<Setting, Failure> {
    match value {
        Text::Input(id) => Ok(Setting::Missing {
            name: secret_name(name, key, secrets, shown)?,
            from: Unfilled::Input(id),
        }),
        Text::Keys { keys, .. } => Ok(Setting::Missing {
            name: secret_name(name, key, secrets, shown)?,
            from: Unfilled::GooseKeys { keys, holds: None },
        }),
        Text::Plain(value) if value.chars().count() < MIN_SECRET_CHARS => {
            Ok(Setting::Literal(value))
        }
        Text::Plain(value) => {
            let name = secret_name(name, key, secrets, shown)?;
            secrets.hold(&value)?;
            let value = SecretString::from(value);
            // Held while the command runs, so a panic's message is redacted
            // of it (#43).
            callgate::secrets::hold_secret(&name, &value);
            callgate::secrets::test_panic("after_secret_read", value.expose_secret());
            Ok(Setting::Secret { name, value })
        }
    }
}

fn secret_name(
    name: &str,
    key: &str,
    secrets: &mut Names,
    shown: &str,
) -> Result<SecretName, Failure> {
    let text = secrets.claim(&secret_base(name, key));
    SecretName::parse(&text).map_err(|error| Failure::server(format!("server `{shown}`: {error}")))
}

/// Refuses a header name `callgate.toml` cannot hold, and one given twice,
/// before any value is read.
fn check_header_names<'a>(
    shown: &str,
    names: impl Iterator<Item = &'a str>,
) -> Result<(), Failure> {
    let mut seen = std::collections::BTreeSet::new();
    for header in names {
        let lower = header.to_ascii_lowercase();
        if !is_http_token(header) || RESERVED_HEADERS.contains(&lower.as_str()) {
            return Err(Failure::server(format!(
                "server `{shown}` sends the header {header:?}, which callgate.toml cannot hold: \
                 it is not an HTTP header name, or callgate or the MCP transport sets it itself"
            )));
        }
        if !seen.insert(lower) {
            return Err(Failure::server(format!(
                "server `{shown}` sends the header `{header}` twice"
            )));
        }
    }
    Ok(())
}

/// A server's `auth` and its other headers, as `callgate.toml` holds them.
type HttpSettings = (Option<Setting>, Vec<(String, Setting)>);

/// Headers as `callgate.toml` holds them: `Authorization: Bearer <token>`
/// as `auth`, every other header in `headers`; every value a secret (#17).
fn http_settings(
    shown: &str,
    name: &str,
    headers: Vec<(String, Text)>,
    secrets: &mut Names,
) -> Result<HttpSettings, Failure> {
    check_header_names(shown, headers.iter().map(|(header, _)| header.as_str()))?;
    let mut auth = None;
    let mut settings = Vec::new();
    for (header, value) in headers {
        let short = |what: &str| -> Failure {
            Failure::server(format!(
                "{what} of server `{shown}` is shorter than {MIN_SECRET_CHARS} characters"
            ))
        };
        let value = match value {
            Text::Plain(value) => value,
            Text::Input(id) => {
                let name = secret_name(name, &header, secrets, shown)?;
                let from = Unfilled::Input(id);
                settings.push((header, Setting::Missing { name, from }));
                continue;
            }
            // goose's `env_keys` in a header (8113532998, ruling 1): the
            // whole value is a secret to add, `auth` for a bearer token.
            // Where it is more than one entry's value, the line that says to
            // add it says what it holds (the reviewer's second read of #718).
            Text::Keys { text, keys } => {
                let bearer = header
                    .eq_ignore_ascii_case("authorization")
                    .then(|| bearer_token(&text))
                    .flatten();
                if let Some(token) = bearer {
                    let holds = (!goose_whole_reference(&token))
                        .then(|| format!("the token after `Bearer ` in the header `{header}`"));
                    let from = Unfilled::GooseKeys { keys, holds };
                    let name = secret_name(name, "authorization", secrets, shown)?;
                    auth = Some(Setting::Missing { name, from });
                } else {
                    let holds = (!goose_whole_reference(&text))
                        .then(|| format!("the whole value of the header `{header}`"));
                    let from = Unfilled::GooseKeys { keys, holds };
                    let name = secret_name(name, &header, secrets, shown)?;
                    settings.push((header, Setting::Missing { name, from }));
                }
                continue;
            }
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
            auth = Some(setting(
                name,
                "authorization",
                Text::Plain(token),
                secrets,
                shown,
            )?);
        } else {
            if value.chars().count() < MIN_SECRET_CHARS {
                return Err(short(&format!("the header `{header}`")));
            }
            settings.push((
                header.clone(),
                setting(name, &header, Text::Plain(value), secrets, shown)?,
            ));
        }
    }
    Ok((auth, settings))
}

/// A field `entry` has, other than `null`.
fn has(entry: &Map<String, Value>, field: &str) -> bool {
    entry.get(field).is_some_and(|value| !value.is_null())
}

fn cannot_keep(shown: &str, field: &str, why: &str) -> Failure {
    Failure::server(format!(
        "server `{shown}` has `{field}`, which callgate cannot keep: {why}"
    ))
}

/// A VS Code `servers` entry (8111388586): `cwd`, `envFile`, `oauth`, a
/// sandbox and a socket or pipe URL stop the import; `dev` and a `false`
/// `sandboxEnabled` are the editor's own, left out silently.
pub(super) fn vscode(
    original: &str,
    name: &str,
    entry: &Value,
    secrets: &mut Names,
    variables: &dyn Variables,
) -> Result<Read, Failure> {
    let shown = original;
    if let Some(map) = entry.as_object() {
        for (field, why) in [
            (
                "cwd",
                "callgate starts every stdio server in its own working directory",
            ),
            (
                "envFile",
                "callgate.toml takes environment values only as secrets or literals",
            ),
            ("oauth", "OAuth arrives with CRD-004 (Phase 4)"),
            (
                "sandbox",
                "callgate does not run a server in VS Code's sandbox",
            ),
        ] {
            if has(map, field) {
                return Err(cannot_keep(shown, field, why));
            }
        }
        match map.get("sandboxEnabled") {
            None | Some(Value::Null | Value::Bool(false)) => {}
            Some(_) => {
                return Err(cannot_keep(
                    shown,
                    "sandboxEnabled",
                    "callgate does not run a server in VS Code's sandbox",
                ));
            }
        }
        if let Some(Value::String(url)) = map.get("url") {
            let lower = url.to_ascii_lowercase();
            for scheme in ["unix://", "pipe://"] {
                if lower.starts_with(scheme) {
                    return Err(Failure::server(format!(
                        "server `{shown}` connects through `{scheme}`, which callgate cannot: it \
                         connects to HTTP servers over the network"
                    )));
                }
            }
        }
    }
    Ok(Read {
        transport: transport_with(
            original,
            name,
            entry,
            secrets,
            variables,
            Types { local: false },
        )?,
        warnings: Vec::new(),
    })
}

/// An entry of the Copilot harness's file (ruling 3 of 8111972963): `local`
/// and `stdio` start a process; a `tools` list limits the model's tools
/// unless it holds `"*"`, so it is not imported and is warned about.
pub(super) fn copilot(
    original: &str,
    name: &str,
    entry: &Value,
    secrets: &mut Names,
    variables: &dyn Variables,
) -> Result<Read, Failure> {
    let shown = original;
    let mut warnings = Vec::new();
    if let Some(map) = entry.as_object() {
        match map.get("tools") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items))
                if items.len() <= 1000 && items.iter().all(Value::is_string) =>
            {
                if !items.iter().any(|item| item == "*") {
                    warnings.push(tool_limit(shown, "tools"));
                }
            }
            Some(_) => {
                return Err(Failure::server(format!(
                    "`tools` of server `{shown}` is not a list of at most 1000 tool names"
                )));
            }
        }
    }
    Ok(Read {
        transport: transport_with(
            original,
            name,
            entry,
            secrets,
            variables,
            Types { local: true },
        )?,
        warnings,
    })
}

fn tool_limit(shown: &str, field: &str) -> String {
    format!(
        "server `{shown}` has `{field}`, which limits the tools the model gets; it is not \
         imported, since the rules in callgate.toml decide that"
    )
}

/// Whether a Codex entry is disabled (`enabled = false`): neither imported
/// nor removed (answer 3 of 8109468138).
pub(super) fn codex_disabled(original: &str, entry: &Value) -> Result<bool, Failure> {
    match entry.get("enabled") {
        None | Some(Value::Bool(true)) => Ok(false),
        Some(Value::Bool(false)) => Ok(true),
        Some(_) => Err(Failure::server(format!(
            "`enabled` of server `{original}` is not true or false"
        ))),
    }
}

/// A Codex `[mcp_servers.<name>]` entry (8111388586). Its values are
/// literal: Codex expands no variables in them, and names environment
/// variables in fields of their own, whose values `init` reads.
pub(super) fn codex(
    original: &str,
    name: &str,
    entry: &Value,
    secrets: &mut Names,
    lookup: Lookup<'_>,
) -> Result<Read, Failure> {
    let shown = original;
    let Some(entry) = entry.as_object() else {
        return Err(Failure::server(format!("server `{shown}` is not a table")));
    };
    for (field, why) in [
        (
            "cwd",
            "callgate starts every stdio server in its own working directory",
        ),
        (
            "http_headers_helper",
            "callgate.toml takes headers only as secrets, not from a program it runs",
        ),
        ("auth", "callgate signs in to no server for Codex"),
        ("oauth", "OAuth arrives with CRD-004 (Phase 4)"),
        ("scopes", "OAuth arrives with CRD-004 (Phase 4)"),
        ("oauth_resource", "OAuth arrives with CRD-004 (Phase 4)"),
    ] {
        if has(entry, field) {
            return Err(cannot_keep(shown, field, why));
        }
    }
    match entry.get("environment_id") {
        None | Some(Value::Null) => {}
        Some(Value::String(id)) if id == "local" => {}
        Some(_) => {
            return Err(cannot_keep(
                shown,
                "environment_id",
                "callgate runs every stdio server on this machine",
            ));
        }
    }
    let warnings: Vec<String> = [
        "enabled_tools",
        "disabled_tools",
        "tools",
        "default_tools_approval_mode",
    ]
    .into_iter()
    .filter(|field| has(entry, field))
    .map(|field| tool_limit(shown, field))
    .collect();
    // A value read from the environment has the bound of any value, 64 KiB,
    // checked as it is read; the refusal names the variable, never its
    // value (CON-002).
    let variable = |variable: &str, field: &str| -> Result<String, Failure> {
        let value = lookup(variable).filter(|value| !value.is_empty()).ok_or_else(|| {
            Failure::server(format!(
                "server `{shown}` refers to the variable `{variable}` in `{field}`, which is not \
                 set; set it and run `callgate init` again"
            ))
        })?;
        if value.len() > super::MAX_TEXT {
            return Err(Failure::server(format!(
                "the variable `{variable}`, which server `{shown}` reads in `{field}`, is longer \
                 than 64 KiB"
            )));
        }
        Ok(value)
    };
    if let Some(url) = string(entry, "url", shown)? {
        if url.contains("${") {
            return Err(Failure::server(format!(
                "the `url` of server `{shown}` refers to a variable; callgate.toml keeps no \
                 environment values outside secrets, so pass it in a header instead"
            )));
        }
        let mut headers: Vec<(String, Text)> = string_map(entry, "http_headers", shown)?
            .into_iter()
            .map(|(header, value)| (header.to_owned(), Text::Plain(value.to_owned())))
            .collect();
        for (header, from) in string_map(entry, "env_http_headers", shown)? {
            headers.push((
                header.to_owned(),
                Text::Plain(variable(from, "env_http_headers")?),
            ));
        }
        if let Some(from) = string(entry, "bearer_token_env_var", shown)? {
            if headers
                .iter()
                .any(|(header, _)| header.eq_ignore_ascii_case("authorization"))
            {
                return Err(Failure::server(format!(
                    "server `{shown}` sends `Authorization` both from `bearer_token_env_var` and \
                     as a header"
                )));
            }
            let token = variable(from, "bearer_token_env_var")?;
            headers.push((
                "Authorization".to_owned(),
                Text::Plain(format!("Bearer {token}")),
            ));
        }
        let (auth, headers) = http_settings(shown, name, headers, secrets)?;
        return Ok(Read {
            transport: Transport::Http {
                url: url.to_owned(),
                legacy_sse: false,
                auth,
                headers,
            },
            warnings,
        });
    }
    let Some(command) = string(entry, "command", shown)? else {
        return Err(Failure::server(format!(
            "server `{shown}` has neither `command` nor `url`"
        )));
    };
    if command.is_empty() {
        return Err(Failure::server(format!(
            "server `{shown}` has an empty `command`"
        )));
    }
    // The shared rules read `args` and `env`; Codex's values are literal.
    let literal = Value::Object(
        ["command", "args", "env"]
            .into_iter()
            .filter_map(|key| entry.get(key).map(|value| (key.to_owned(), value.clone())))
            .collect(),
    );
    let Transport::Stdio { args, env, .. } = transport_with(
        original,
        name,
        &literal,
        secrets,
        &Literal,
        Types { local: false },
    )?
    else {
        unreachable!("a literal entry with a command is a stdio entry");
    };
    let env_inherit = env_vars(shown, entry.get("env_vars"))?;
    Ok(Read {
        transport: Transport::Stdio {
            command: command.to_owned(),
            args,
            env,
            env_inherit,
        },
        warnings,
    })
}

/// Codex's values, as written.
struct Literal;

impl Variables for Literal {
    fn expand_in(
        &self,
        text: &str,
        _server: &str,
        _what: &str,
        _whole: bool,
        _expansion: &Expansion<'_>,
    ) -> Result<Text, Failure> {
        Ok(Text::Plain(text.to_owned()))
    }
}

/// Codex's `env_vars`, the names a server also gets from Codex's own
/// environment, as `env_inherit`: a name, or `{ name, source }` with the
/// `local` source. The remote source and callgate's own `CALLGATE_*` stop
/// the import.
fn env_vars(shown: &str, value: Option<&Value>) -> Result<Vec<String>, Failure> {
    let items = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) if items.len() <= 256 => items,
        Some(_) => {
            return Err(Failure::server(format!(
                "`env_vars` of server `{shown}` is not a list of at most 256 variables"
            )));
        }
    };
    let mut names = Vec::new();
    for item in items {
        let (name, source) = match item {
            Value::String(name) => (name.as_str(), None),
            Value::Object(map) => (
                map.get("name").and_then(Value::as_str).unwrap_or_default(),
                map.get("source"),
            ),
            _ => ("", None),
        };
        match source {
            None | Some(Value::Null) => {}
            Some(Value::String(source)) if source == "local" => {}
            Some(_) => {
                return Err(Failure::server(format!(
                    "server `{shown}` takes `{name}` from a source other than Codex's own \
                     environment (`env_vars`), which callgate cannot: it passes only its own \
                     variables"
                )));
            }
        }
        if name.starts_with("CALLGATE_") {
            return Err(Failure::server(format!(
                "server `{shown}` passes `{name}` through (`env_vars`), one of callgate's own \
                 variables, which it never passes to a server"
            )));
        }
        if !inheritable(name) {
            return Err(Failure::server(format!(
                "`env_vars` of server `{shown}` holds `{name}`, which is not an environment \
                 variable name callgate can pass (`[A-Z_][A-Z0-9_]*`)"
            )));
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

/// A name `env_inherit` takes, by `callgate check`'s rule (#114).
fn inheritable(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_uppercase() || first == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

// --- goose (#17) ---------------------------------------------------------------------

/// What `init` does with one goose entry, by its `type` and `enabled`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum GooseState {
    /// An entry `init` leaves as it is and does not list: goose's own
    /// extension (`builtin`, `platform`; answer 3 of 8109468138), one of
    /// type `sse`, which goose no longer runs (8111388586), or one whose
    /// `type` goose v1.64.0 does not have, or that has none (8172932587).
    /// `what` says what it is, for the message when it stands under the id
    /// `callgate`; `warning` is the warning about it, where there is one.
    Left {
        what: String,
        warning: Option<String>,
    },
    /// `enabled: false`: left, and listed as skipped.
    Disabled,
    /// `enabled: true`: imported.
    On,
}

/// goose's `type` and `enabled` of `entry`, as goose v1.64.0 reads them.
/// goose reads an entry as `ExtensionEntry { enabled: bool, … }` with
/// `serde_yaml`, which gives a `bool` only for a plain `true`, `True`,
/// `TRUE`, `false`, `False` or `FALSE`, and skips an entry that does not
/// read ("Skipping malformed extension config entry",
/// `parse_extensions_map`), so it never runs it. Where `init` would read an
/// entry goose does not, it stops, naming the server and the field: it never
/// imports a server goose has off, and never skips one goose has on
/// (8166093952, addition 3). A `type` is where goose's versions differ, so
/// an entry whose `type` this one does not have, or that has none, is left
/// as it is with a warning, whatever its `enabled` (8172932587).
pub(super) fn goose_state(original: &str, entry: &Value) -> Result<GooseState, Failure> {
    let shown = original;
    let Some(map) = entry.as_object() else {
        return Err(Failure::server(format!(
            "server `{shown}` is not a mapping"
        )));
    };
    // An entry of a type this goose does not have: left, with a warning
    // that does not claim the user's goose never runs it (8172932587).
    let unknown = |what: String, has: String| GooseState::Left {
        warning: Some(format!(
            "server `{shown}` {has}; callgate did not import it and left it in the file as it \
             is. If your goose runs it, its calls do not pass through callgate"
        )),
        what,
    };
    match map.get("type") {
        Some(Value::String(kind)) => match kind.as_str() {
            "builtin" | "platform" => {
                return Ok(GooseState::Left {
                    what: format!("goose's own `{kind}` extension"),
                    warning: None,
                });
            }
            "sse" => {
                return Ok(GooseState::Left {
                    what: "an `sse` extension".to_owned(),
                    warning: Some(format!(
                        "server `{shown}` is an `sse` extension, which goose no longer runs \
                         (\"SSE is not supported\"); it is not imported and stays in the file as \
                         it is. If the server speaks Streamable HTTP, make it a \
                         `streamable_http` extension and run callgate init again"
                    )),
                });
            }
            "stdio" | "streamable_http" => {}
            other => {
                let kind = shown_type(other);
                return Ok(unknown(
                    format!("an extension of the type `{kind}`"),
                    format!(
                        "has the type `{kind}`, which goose v1.64.0 (the version callgate init \
                         reads) does not have"
                    ),
                ));
            }
        },
        None | Some(Value::Null) => {
            return Ok(unknown(
                "an extension with no `type`".to_owned(),
                "has no `type`".to_owned(),
            ));
        }
        Some(_) => {
            return Ok(unknown(
                "an extension whose `type` is not text".to_owned(),
                "has a `type` that is not text".to_owned(),
            ));
        }
    }
    match map.get("enabled") {
        Some(Value::Bool(true)) => Ok(GooseState::On),
        Some(Value::Bool(false)) => Ok(GooseState::Disabled),
        _ => Err(Failure::server(format!(
            "`enabled` of server `{shown}` is not `true` or `false` as goose reads it (only a \
             plain true, True, TRUE, false, False or FALSE); goose skips an entry it cannot read \
             and never runs it, so callgate init stops; write `enabled: true` or `enabled: \
             false` and run it again"
        ))),
    }
}

/// A `type` from goose's file, for a message: at most 64 characters, and
/// each character a terminal would not show as itself written as an escape,
/// as text from a client's file is.
fn shown_type(kind: &str) -> String {
    let mut cut: String = kind.chars().take(64).collect();
    if cut.len() < kind.len() {
        cut.push('…');
    }
    crate::escape::line(&cut)
}

/// A field of goose's entry that goose's types refuse, so it skips the
/// entry.
fn malformed(shown: &str, field: &str, what: &str) -> Failure {
    Failure::server(format!(
        "`{field}` of server `{shown}` is not {what} as goose reads it; goose skips an entry it \
         cannot read and never runs it, so callgate init stops; fix it and run it again"
    ))
}

/// goose's `envs` names it never passes to a server, compared without case
/// (`Envs::DISALLOWED_KEYS`, `crates/oi-kit-agent/src/extension.rs` at
/// v1.64.0). goose drops them from `envs` and from what `env_keys` gives,
/// with a warning; `init` does the same.
const GOOSE_DISALLOWED_ENV: [&str; 31] = [
    "PATH",
    "PATHEXT",
    "SystemRoot",
    "windir",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_BIND_NOW",
    "LD_ASSUME_KERNEL",
    "DYLD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_FRAMEWORK_PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "NODE_OPTIONS",
    "RUBYOPT",
    "GEM_PATH",
    "GEM_HOME",
    "CLASSPATH",
    "GO111MODULE",
    "GOROOT",
    "APPINIT_DLLS",
    "SESSIONNAME",
    "ComSpec",
    "TEMP",
    "TMP",
    "LOCALAPPDATA",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
];

fn goose_disallowed(key: &str) -> bool {
    GOOSE_DISALLOWED_ENV
        .iter()
        .any(|name| name.eq_ignore_ascii_case(key))
}

/// A text field goose requires (`cmd`, `uri`), bounded.
fn goose_required<'a>(
    map: &'a Map<String, Value>,
    field: &str,
    shown: &str,
) -> Result<&'a str, Failure> {
    match map.get(field) {
        None => Err(Failure::server(format!(
            "server `{shown}` has no `{field}`, which goose needs to start it; goose skips an \
             entry it cannot read, so callgate init stops; add it and run it again"
        ))),
        Some(Value::String(text)) if text.len() <= super::MAX_TEXT => Ok(text),
        Some(Value::String(_)) => Err(Failure::server(format!(
            "`{field}` of server `{shown}` is longer than 64 KiB"
        ))),
        Some(_) => Err(malformed(shown, field, "text")),
    }
}

/// A field goose reads as optional text (`name`, `cwd`, `socket`, …): absent
/// or text. A `null` `name` is refused too, since goose fills in only a
/// missing one.
fn goose_optional_text<'a>(
    map: &'a Map<String, Value>,
    field: &str,
    shown: &str,
    null: bool,
) -> Result<Option<&'a str>, Failure> {
    match map.get(field) {
        None => Ok(None),
        Some(Value::Null) if null => Ok(None),
        Some(Value::String(text)) if text.len() <= super::MAX_TEXT => Ok(Some(text)),
        Some(Value::String(_)) => Err(Failure::server(format!(
            "`{field}` of server `{shown}` is longer than 64 KiB"
        ))),
        Some(_) => Err(malformed(shown, field, "text")),
    }
}

/// A list of text goose reads (`args`, `env_keys`, `available_tools`,
/// `scopes`): absent (an error when `required`) or a list of at most 256
/// texts. `null` is not a list to goose.
fn goose_list(
    map: &Map<String, Value>,
    field: &str,
    shown: &str,
    required: bool,
) -> Result<Vec<String>, Failure> {
    match map.get(field) {
        None if required => Err(Failure::server(format!(
            "server `{shown}` has no `{field}`, which goose needs (an empty list, `[]`, when there \
             are none); goose skips an entry it cannot read, so callgate init stops; add it and \
             run it again"
        ))),
        None => Ok(Vec::new()),
        Some(Value::Array(items)) if items.len() <= 256 => items
            .iter()
            .map(|item| match item {
                Value::String(text) if text.len() <= super::MAX_TEXT => Ok(text.clone()),
                Value::String(_) => Err(Failure::server(format!(
                    "an item of `{field}` of server `{shown}` is longer than 64 KiB"
                ))),
                _ => Err(malformed(shown, field, "a list of text")),
            })
            .collect(),
        Some(Value::Array(_)) => Err(Failure::server(format!(
            "`{field}` of server `{shown}` holds more than 256 items"
        ))),
        Some(_) => Err(malformed(shown, field, "a list of text")),
    }
}

/// A mapping of text goose reads (`envs`, `headers`): absent, or at most
/// 256 texts by name, in file order.
fn goose_map(
    map: &Map<String, Value>,
    field: &str,
    shown: &str,
) -> Result<Vec<(String, String)>, Failure> {
    match map.get(field) {
        None => Ok(Vec::new()),
        Some(Value::Object(items)) if items.len() <= 256 => items
            .iter()
            .map(|(key, value)| match value {
                Value::String(text) if text.len() <= super::MAX_TEXT => {
                    Ok((key.clone(), text.clone()))
                }
                Value::String(_) => Err(Failure::server(format!(
                    "`{field}.{key}` of server `{shown}` is longer than 64 KiB"
                ))),
                _ => Err(malformed(shown, &format!("{field}.{key}"), "text")),
            })
            .collect(),
        Some(Value::Object(_)) => Err(Failure::server(format!(
            "`{field}` of server `{shown}` holds more than 256 entries"
        ))),
        Some(_) => Err(malformed(shown, field, "a mapping of text")),
    }
}

/// The `$NAME` and `${NAME}` references in `text`, as goose finds them
/// (`RE_ENV`: `\$\{\s*([^{}\s]+)\s*\}|\$([A-Za-z_][A-Za-z0-9_]*)`), left to
/// right: each one's range and name.
fn goose_references(text: &str) -> Vec<(Range<usize>, &str)> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(offset) = text[at..].find('$') {
        let start = at + offset;
        let after = &text[start + 1..];
        if let Some(inner) = after.strip_prefix('{') {
            let lead = inner.len() - inner.trim_start().len();
            let name_part = &inner[lead..];
            let name_len = name_part
                .find(|c: char| c == '{' || c == '}' || c.is_whitespace())
                .unwrap_or(name_part.len());
            if name_len > 0 {
                let rest = &name_part[name_len..];
                let trail = rest.len() - rest.trim_start().len();
                if rest[trail..].starts_with('}') {
                    let end = start + 2 + lead + name_len + trail + 1;
                    found.push((start..end, &name_part[..name_len]));
                    at = end;
                    continue;
                }
            }
        }
        let name_len = after
            .char_indices()
            .take_while(|(n, c)| {
                c.is_ascii_alphabetic() || *c == '_' || (*n > 0 && c.is_ascii_digit())
            })
            .count();
        if name_len > 0 {
            let end = start + 1 + name_len;
            found.push((start..end, &after[..name_len]));
            at = end;
        } else {
            at = start + 1;
        }
    }
    found
}

/// Whether `text` is one `$NAME` or `${NAME}` reference and nothing else.
fn goose_whole_reference(text: &str) -> bool {
    matches!(goose_references(text).as_slice(), [(range, _)] if *range == (0..text.len()))
}

/// The text `envs` references fill into one goose file's `uri` and header
/// values, summed as each field is filled: at most the bound of a client
/// file, 64 MiB, so one file cannot ask for more however many fields it has
/// (the architect's delta read of #718, 8174381135, point 2).
pub(super) struct Filled<'a> {
    file: &'a Path,
    bytes: u64,
}

impl<'a> Filled<'a> {
    pub(super) fn new(file: &'a Path) -> Self {
        Filled { file, bytes: 0 }
    }

    /// Counts one field's filled `text`; past the bound, `init` stops
    /// before the next field is filled.
    fn add(&mut self, text: &str) -> Result<(), Failure> {
        let length = u64::try_from(text.len()).unwrap_or(u64::MAX);
        self.bytes = self.bytes.saturating_add(length);
        if self.bytes > super::MAX_CLIENT_FILE {
            return Err(Failure::client_file(format!(
                "{}: the text goose's `envs` references fill into its servers' `uri` and \
                 header values comes to more than 64 MiB, the bound of a client file, so \
                 callgate init left the file as it is",
                self.file.display()
            )));
        }
        Ok(())
    }
}

/// `text`, the field `field` of server `shown`, with each reference to an
/// `envs` entry replaced by its value, as goose does (`substitute_env_vars`);
/// a reference to anything else is left as written. The `envs` and
/// `env_keys` names it uses go into `used`, and the `env_keys` names it
/// holds, whose values goose keeps itself, are returned. The result has the
/// field's own bound, 64 KiB, checked as it is built, so references cannot
/// make it larger than that (the architect's read of #718, item 2).
fn goose_substitute(
    text: &str,
    field: &str,
    shown: &str,
    envs: &[(String, String)],
    env_keys: &[String],
    used: &mut BTreeSet<String>,
) -> Result<(String, Vec<String>), Failure> {
    let too_long = || {
        Failure::server(format!(
            "`{field}` of server `{shown}` is longer than 64 KiB"
        ))
    };
    let mut out = String::new();
    let mut keys = Vec::new();
    let mut last = 0;
    for (range, name) in goose_references(text) {
        let before = &text[last..range.start];
        let filled = match envs.iter().find(|(key, _)| key == name) {
            Some((_, value)) => {
                used.insert(name.to_owned());
                value.as_str()
            }
            None => {
                if env_keys.iter().any(|key| key == name) {
                    used.insert(name.to_owned());
                    if !keys.iter().any(|key| key == name) {
                        keys.push(name.to_owned());
                    }
                }
                &text[range.clone()]
            }
        };
        if out.len() + before.len() + filled.len() > super::MAX_TEXT {
            return Err(too_long());
        }
        out.push_str(before);
        out.push_str(filled);
        last = range.end;
    }
    let rest = &text[last..];
    if out.len() + rest.len() > super::MAX_TEXT {
        return Err(too_long());
    }
    out.push_str(rest);
    Ok((out, keys))
}

/// An enabled goose entry (`stdio` or `streamable_http`), checked field by
/// field as goose reads it, with its secrets named (8111388586,
/// 8113532998). `cmd` and `args` are passed as written; `envs` become the
/// server's environment, a value of four characters or more a secret; each
/// `env_keys` name a secret `init` cannot fill. An HTTP entry's `uri` and
/// headers take the values of the `envs` entries they name; one naming an
/// `env_keys` entry makes the header a secret to add, and the `uri` cannot
/// hold one, nor an `envs` value long enough to be a secret. Filled text has
/// its field's bound. `cwd`, a socket and OAuth fields stop the import;
/// `available_tools` is warned about; goose's own handling (`name`,
/// `description`, `timeout`, `bundled`) is left out silently.
pub(super) fn goose(
    original: &str,
    name: &str,
    entry: &Value,
    secrets: &mut Names,
    filled: &mut Filled<'_>,
) -> Result<Read, Failure> {
    let shown = original;
    let Some(map) = entry.as_object() else {
        return Err(Failure::server(format!(
            "server `{shown}` is not a mapping"
        )));
    };
    goose_optional_text(map, "name", shown, false)?;
    goose_optional_text(map, "description", shown, true)?;
    match map.get("timeout") {
        None | Some(Value::Null) => {}
        Some(Value::Number(number)) if number.is_u64() => {}
        Some(_) => return Err(malformed(shown, "timeout", "a whole number of seconds")),
    }
    match map.get("bundled") {
        None | Some(Value::Null | Value::Bool(_)) => {}
        Some(_) => return Err(malformed(shown, "bundled", "`true` or `false`")),
    }
    let mut warnings = Vec::new();
    if !goose_list(map, "available_tools", shown, false)?.is_empty() {
        warnings.push(tool_limit(shown, "available_tools"));
    }
    let stdio = map.get("type").and_then(Value::as_str) == Some("stdio");
    // `env` is another name for a stdio entry's `envs`.
    let envs_field = if stdio && map.contains_key("env") {
        if map.contains_key("envs") {
            return Err(malformed(
                shown,
                "envs",
                "given once (it is here as both `env` and `envs`)",
            ));
        }
        "env"
    } else {
        "envs"
    };
    let mut envs = goose_map(map, envs_field, shown)?;
    let mut env_keys = goose_list(map, "env_keys", shown, false)?;
    for (field, key) in envs
        .iter()
        .map(|(key, _)| (envs_field, key))
        .chain(env_keys.iter().map(|key| ("env_keys", key)))
        .filter(|(_, key)| goose_disallowed(key))
    {
        warnings.push(format!(
            "server `{shown}` has `{key}` in `{field}`, which goose never passes to a server; it \
             is not imported either"
        ));
    }
    envs.retain(|(key, _)| !goose_disallowed(key));
    env_keys.retain(|key| !goose_disallowed(key));
    // An `envs` value shadows the `env_keys` entry of the same name.
    env_keys.retain(|key| !envs.iter().any(|(name, _)| name == key));
    if stdio {
        let command = goose_required(map, "cmd", shown)?;
        if command.is_empty() {
            return Err(Failure::server(format!(
                "server `{shown}` has an empty `cmd`"
            )));
        }
        let args = goose_list(map, "args", shown, true)?;
        if goose_optional_text(map, "cwd", shown, true)?.is_some() {
            return Err(cannot_keep(
                shown,
                "cwd",
                "callgate starts every stdio server in its own working directory",
            ));
        }
        let mut env = Vec::new();
        for (key, value) in envs {
            if !is_env_name(&key) {
                return Err(Failure::server(format!(
                    "server `{shown}` sets the environment variable `{key}`, which is not a valid name"
                )));
            }
            let setting = setting(name, &key, Text::Plain(value), secrets, shown)?;
            env.push((key, setting));
        }
        for key in env_keys {
            if !is_env_name(&key) {
                return Err(Failure::server(format!(
                    "server `{shown}` takes the environment variable `{key}` from goose \
                     (`env_keys`), which is not a valid name"
                )));
            }
            let text = Text::Keys {
                text: String::new(),
                keys: vec![key.clone()],
            };
            let setting = setting(name, &key, text, secrets, shown)?;
            env.push((key, setting));
        }
        return Ok(Read {
            transport: Transport::Stdio {
                command: command.to_owned(),
                args,
                env,
                env_inherit: Vec::new(),
            },
            warnings,
        });
    }
    let uri = goose_required(map, "uri", shown)?;
    if goose_optional_text(map, "socket", shown, true)?.is_some() {
        return Err(Failure::server(format!(
            "server `{shown}` connects through a Unix socket (`socket`), which callgate cannot: it \
             connects to HTTP servers over the network"
        )));
    }
    for field in ["client_id", "client_secret_key"] {
        if has(map, field) {
            return Err(cannot_keep(
                shown,
                field,
                "callgate.toml holds no OAuth client for a server; OAuth arrives with CRD-004 \
                 (Phase 4)",
            ));
        }
    }
    match map.get("scopes") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) if items.is_empty() => {}
        Some(_) => {
            return Err(cannot_keep(
                shown,
                "scopes",
                "callgate.toml holds no OAuth client for a server; OAuth arrives with CRD-004 \
                 (Phase 4)",
            ));
        }
    }
    // callgate.toml is a project file, and a URL in it is not a secret: a
    // `uri` cannot take an `envs` value that would be one anywhere else (the
    // architect's read of #718, item 1). A shorter one is filled in.
    for (_, reference) in goose_references(uri) {
        if let Some((key, value)) = envs.iter().find(|(key, _)| key == reference)
            && value.chars().count() >= MIN_SECRET_CHARS
        {
            return Err(Failure::server(format!(
                "the `uri` of server `{shown}` names goose's `envs` entry `{key}`, whose value \
                 is a secret by callgate's rule ({MIN_SECRET_CHARS} characters or more); a URL \
                 is not a secret, so callgate.toml cannot hold it; write the value into the \
                 `uri` in goose's file, or send it in a header, and run callgate init again"
            )));
        }
    }
    let mut used = BTreeSet::new();
    let (url, keys) = goose_substitute(uri, "uri", shown, &envs, &env_keys, &mut used)?;
    filled.add(&url)?;
    if let Some(key) = keys.first() {
        return Err(Failure::server(format!(
            "the `uri` of server `{shown}` names goose's `env_keys` entry `{key}`, whose value \
             goose keeps itself; a URL is not a secret, so callgate.toml cannot hold it; write \
             the value into the `uri`, or send it in a header, and run callgate init again"
        )));
    }
    let given = goose_map(map, "headers", shown)?;
    check_header_names(shown, given.iter().map(|(header, _)| header.as_str()))?;
    let mut headers = Vec::new();
    for (header, value) in given {
        let field = format!("headers.{header}");
        let (text, keys) = goose_substitute(&value, &field, shown, &envs, &env_keys, &mut used)?;
        filled.add(&text)?;
        let text = if keys.is_empty() {
            Text::Plain(text)
        } else {
            Text::Keys { text, keys }
        };
        headers.push((header, text));
    }
    for (field, key) in envs
        .iter()
        .map(|(key, _)| ("envs", key))
        .chain(env_keys.iter().map(|key| ("env_keys", key)))
        .filter(|(_, key)| !used.contains(*key))
    {
        warnings.push(format!(
            "server `{shown}` has `{key}` in `{field}`, which neither its `uri` nor a header \
             names, so it is not imported"
        ));
    }
    let (auth, headers) = http_settings(shown, name, headers, secrets)?;
    Ok(Read {
        transport: Transport::Http {
            url,
            legacy_sse: false,
            auth,
            headers,
        },
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn none(_: &str) -> Option<String> {
        None
    }

    /// A lookup whose `LONG` and `COPILOT_MCP_LONG` are 1 KiB, counting the
    /// bytes it hands out.
    fn counting(built: &std::cell::Cell<usize>) -> impl Fn(&str) -> Option<String> + '_ {
        move |name: &str| {
            (name == "LONG" || name == "COPILOT_MCP_LONG").then(|| {
                built.set(built.get() + 1024);
                "v".repeat(1024)
            })
        }
    }

    /// CON-002: VS Code's `${env:VAR}` and the Copilot file's references
    /// are expanded within the field's bound, checked while the text is
    /// built: thousands of references to a long variable stop at 64 KiB,
    /// having taken no more than the bound and one value.
    #[test]
    fn con_002_vscode_and_copilot_variables_stop_at_the_fields_bound_while_they_expand() {
        let built = std::cell::Cell::new(0usize);
        let lookup = counting(&built);
        let vars = Vscode {
            workspace: None,
            home: PathBuf::from("/h"),
            lookup: &lookup,
        };
        let Err(failure) = vars.expand_in(
            &"${env:LONG}".repeat(5000),
            "s",
            "args",
            false,
            &Expansion::new(None),
        ) else {
            panic!("VS Code: past the bound, and not refused");
        };
        assert!(
            built.get() <= super::super::MAX_TEXT + 1024,
            "VS Code built {}",
            built.get()
        );
        assert!(failure.message.contains("`args`"), "{}", failure.message);
        for text in ["${LONG}".repeat(5000), "$COPILOT_MCP_LONG ".repeat(5000)] {
            built.set(0);
            let vars = Copilot(&lookup);
            let Err(failure) = vars.expand_in(&text, "s", "args", false, &Expansion::new(None))
            else {
                panic!("Copilot: past the bound, and not refused");
            };
            assert!(
                built.get() <= super::super::MAX_TEXT + 1024,
                "Copilot built {}",
                built.get()
            );
            assert!(failure.message.contains("`args`"), "{}", failure.message);
        }
    }

    /// CON-002: every byte the expanders build for one client file counts
    /// toward the file's bound, 64 MiB: fields of 63,000 bytes each, within
    /// their own bound, expanded through one file's `InFile`, are refused
    /// once their text passes it, for Claude Code's `${VAR}`, VS Code's
    /// `${env:VAR}` and the Copilot file's `${VAR}` and `$COPILOT_MCP_VAR`.
    #[test]
    fn con_002_each_expander_counts_its_text_toward_the_files_bound() {
        let value = "v".repeat(7000);
        let lookup =
            |name: &str| (name == "LONG" || name == "COPILOT_MCP_LONG").then(|| value.clone());
        let vscode = Vscode {
            workspace: None,
            home: PathBuf::from("/h"),
            lookup: &lookup,
        };
        let claude = Claude(&lookup);
        let copilot = Copilot(&lookup);
        let cases: [(&str, &dyn Variables, String); 4] = [
            ("Claude Code", &claude, "${LONG}".repeat(9)),
            ("VS Code", &vscode, "${env:LONG}".repeat(9)),
            ("Copilot ${…}", &copilot, "${LONG}".repeat(9)),
            ("Copilot $…", &copilot, "$COPILOT_MCP_LONG ".repeat(9)),
        ];
        for (client, variables, field) in cases {
            let expansion = Expansion::new(None);
            let file = InFile {
                variables,
                expansion: &expansion,
            };
            let refused = (0..1200).find_map(|_| {
                file.expand(&field, "s", "args", false)
                    .err()
                    .map(|failure| failure.message)
            });
            let Some(message) = refused else {
                panic!("{client}: 1,200 fields of 63,000 bytes were not refused");
            };
            assert!(message.contains("64 MiB"), "{client}: {message}");
        }
    }

    /// CON-002: VS Code's `${workspaceFolder}` and `${userHome}` count
    /// toward both bounds, as `${env:VAR}` does: a path may have 4,096
    /// bytes for a reference of 18 (the reviewer's second read,
    /// 6561234771, finding 4).
    #[test]
    fn con_002_vscode_paths_count_toward_the_fields_and_the_files_bound() {
        let long = PathBuf::from(format!("/{}", "p".repeat(3999)));
        let vars = Vscode {
            workspace: Some(long.clone()),
            home: long,
            lookup: &none,
        };
        for reference in ["${workspaceFolder}", "${userHome}"] {
            let Err(failure) = vars.expand_in(
                &reference.repeat(20),
                "s",
                "args",
                false,
                &Expansion::new(None),
            ) else {
                panic!("{reference}: 80,000 bytes in one field, and not refused");
            };
            assert!(
                failure.message.contains("64 KiB"),
                "{reference}: {}",
                failure.message
            );
            let expansion = Expansion::new(None);
            let file = InFile {
                variables: &vars,
                expansion: &expansion,
            };
            let field = reference.repeat(15);
            let refused = (0..1200).find_map(|_| {
                file.expand(&field, "s", "args", false)
                    .err()
                    .map(|failure| failure.message)
            });
            assert!(
                refused
                    .as_deref()
                    .is_some_and(|message| message.contains("64 MiB")),
                "{reference}: fields of 60,000 bytes over 64 MiB: {refused:?}"
            );
        }
    }

    /// CON-002: a piece that would take a field past its bound is refused
    /// before it is added: `out` at 64 KiB, one byte more is an `Err`, and
    /// `out` is as it was (the tester's 6561581788, point 3).
    #[test]
    fn con_002_a_piece_past_the_fields_bound_is_refused_before_it_is_added() {
        let expansion = Expansion::new(None);
        let mut out = "v".repeat(super::super::MAX_TEXT);
        let Err(failure) = expansion.push(&mut out, "w", "s", "args") else {
            panic!("one byte past the bound, and not refused");
        };
        assert_eq!(out.len(), super::super::MAX_TEXT, "{}", failure.message);
        assert!(
            out.bytes().all(|b| b == b'v'),
            "a byte was added before the refusal"
        );
        let mut within = String::new();
        assert!(expansion.push(&mut within, "w", "s", "args").is_ok());
        assert_eq!(within, "w");
    }

    #[test]
    fn con_002_vscode_variables_expand_or_stop_the_import() {
        let lookup = |name: &str| (name == "REGION").then(|| "bd".to_owned());
        let vars = Vscode {
            workspace: Some(PathBuf::from("/w")),
            home: PathBuf::from("/h"),
            lookup: &lookup,
        };
        let plain =
            |text: &str| match vars.expand_in(text, "s", "args", false, &Expansion::new(None)) {
                Ok(Text::Plain(text)) => text,
                Ok(Text::Input(_)) => panic!("an input"),
                Ok(Text::Keys { .. }) => panic!("goose keys"),
                Err(failure) => panic!("{}", failure.message),
            };
        assert_eq!(
            plain("${workspaceFolder}/d:${userHome}:${env:REGION}"),
            "/w/d:/h:bd"
        );
        assert_eq!(plain("${unclosed"), "${unclosed");
        assert!(matches!(
            vars.expand_in("${input:tok}", "s", "env", true, &Expansion::new(None)),
            Ok(Text::Input(id)) if id == "tok"
        ));
        for (text, named) in [
            ("${input:tok}", "input:tok"),
            ("x${input:tok}", "input:tok"),
            ("${env:UNSET}", "UNSET"),
            ("${workspaceFolderBasename}", "workspaceFolderBasename"),
        ] {
            let Err(failure) = vars.expand_in(text, "s", "args", false, &Expansion::new(None))
            else {
                panic!("{text} expanded");
            };
            assert!(failure.message.contains(named), "{}", failure.message);
        }
        let user = Vscode {
            workspace: None,
            home: PathBuf::from("/h"),
            lookup: &none,
        };
        assert!(
            user.expand_in(
                "${workspaceFolder}",
                "s",
                "args",
                false,
                &Expansion::new(None)
            )
            .is_err()
        );
    }

    #[test]
    fn con_002_copilot_variables_expand_bare_copilot_names_only() {
        let lookup = |name: &str| {
            [("COPILOT_MCP_MODE", "ro"), ("ZONE", "sth")]
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        };
        let vars = Copilot(&lookup);
        let Ok(Text::Plain(text)) = vars.expand_in(
            "$COPILOT_MCP_MODE/$HOME/${ZONE}/${UNSET:-d}/$",
            "s",
            "args",
            false,
            &Expansion::new(None),
        ) else {
            panic!("refused");
        };
        assert_eq!(text, "ro/$HOME/sth/d/$");
        let Err(failure) = vars.expand_in(
            "$COPILOT_MCP_OTHER",
            "s",
            "args",
            false,
            &Expansion::new(None),
        ) else {
            panic!("an unset name expanded");
        };
        assert!(
            failure.message.contains("COPILOT_MCP_OTHER"),
            "{}",
            failure.message
        );
        assert!(vars.in_url("https://x/$COPILOT_MCP_MODE"));
    }

    #[test]
    fn con_002_codex_env_vars_become_names_to_inherit() {
        let names = env_vars(
            "s",
            Some(&json!(["A_B", {"name": "C", "source": "local"}, {"name": "D"}])),
        )
        .expect("read");
        assert_eq!(names, ["A_B", "C", "D"]);
        for (value, named) in [
            (json!([{"name": "T", "source": "remote"}]), "env_vars"),
            (json!(["CALLGATE_X"]), "CALLGATE_X"),
            (json!(["lower"]), "lower"),
            (json!("A"), "env_vars"),
        ] {
            let Err(failure) = env_vars("s", Some(&value)) else {
                panic!("{value} accepted");
            };
            assert!(failure.message.contains(named), "{}", failure.message);
        }
    }
}
