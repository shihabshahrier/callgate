//! How each client's server entries are read (CON-002, #17): its
//! variables, and its fields beyond those every client shares. A field that
//! changes how a server starts, or that confined it, and that callgate
//! cannot keep stops the import, naming the server and the field; a field
//! that limits the model's tools is not imported and is named in a
//! warning; the client's own handling (timeouts, `dev`) is left out
//! silently (8111388586).

use std::path::PathBuf;

use callgate::secrets::{ExposeSecret, MIN_SECRET_CHARS, SecretName, SecretString};
use serde_json::{Map, Value};

use super::{
    Failure, Names, RESERVED_HEADERS, Setting, Transport, bearer_token, expand_with, is_env_name,
    is_http_token, secret_base, string, string_map,
};

/// A text value of an entry, its variables expanded.
pub(super) enum Text {
    Plain(String),
    /// A VS Code input, `${input:<id>}`: a value the editor asks for, so
    /// none is in the file.
    Input(String),
}

/// How a client's text values are expanded.
pub(super) trait Variables {
    /// `text`, the `what` of server `server`, expanded. `whole` is set for
    /// an env or header value, where a VS Code input may be the whole value.
    fn expand(&self, text: &str, server: &str, what: &str, whole: bool) -> Result<Text, Failure>;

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
    fn expand(&self, text: &str, server: &str, what: &str, _whole: bool) -> Result<Text, Failure> {
        expand_with(text, server, what, self.0).map(Text::Plain)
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
    fn expand(&self, text: &str, server: &str, what: &str, whole: bool) -> Result<Text, Failure> {
        let mut out = String::new();
        let mut rest = text;
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let Some(end) = after.find('}') else {
                out.push_str(&rest[start..]);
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
                out.push_str(&workspace.display().to_string());
            } else if inner == "userHome" {
                out.push_str(&self.home.display().to_string());
            } else if let Some(variable) = inner.strip_prefix("env:") {
                match (self.lookup)(variable).filter(|value| !value.is_empty()) {
                    Some(value) => out.push_str(&value),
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
        out.push_str(rest);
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
    fn expand(&self, text: &str, server: &str, what: &str, _whole: bool) -> Result<Text, Failure> {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find('$') {
            out.push_str(&rest[..at]);
            let after = &rest[at..];
            if after.starts_with("${") {
                let Some(end) = after.find('}') else {
                    out.push_str(after);
                    return Ok(Text::Plain(out));
                };
                out.push_str(&expand_with(&after[..=end], server, what, self.0)?);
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
                out.push_str(&value);
                rest = &after[1 + name_len..];
            } else {
                out.push('$');
                rest = &after[1..];
            }
        }
        out.push_str(rest);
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
            input: id,
        }),
        Text::Plain(value) if value.chars().count() < MIN_SECRET_CHARS => {
            Ok(Setting::Literal(value))
        }
        Text::Plain(value) => {
            let name = secret_name(name, key, secrets, shown)?;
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
                settings.push((header, Setting::Missing { name, input: id }));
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
    variables: &Vscode<'_>,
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
    variables: &Copilot<'_>,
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
    let variable = |variable: &str, field: &str| -> Result<String, Failure> {
        lookup(variable).filter(|value| !value.is_empty()).ok_or_else(|| {
            Failure::server(format!(
                "server `{shown}` refers to the variable `{variable}` in `{field}`, which is not \
                 set; set it and run `callgate init` again"
            ))
        })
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
    fn expand(
        &self,
        text: &str,
        _server: &str,
        _what: &str,
        _whole: bool,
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn none(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn con_002_vscode_variables_expand_or_stop_the_import() {
        let lookup = |name: &str| (name == "REGION").then(|| "bd".to_owned());
        let vars = Vscode {
            workspace: Some(PathBuf::from("/w")),
            home: PathBuf::from("/h"),
            lookup: &lookup,
        };
        let plain = |text: &str| match vars.expand(text, "s", "args", false) {
            Ok(Text::Plain(text)) => text,
            Ok(Text::Input(_)) => panic!("an input"),
            Err(failure) => panic!("{}", failure.message),
        };
        assert_eq!(
            plain("${workspaceFolder}/d:${userHome}:${env:REGION}"),
            "/w/d:/h:bd"
        );
        assert_eq!(plain("${unclosed"), "${unclosed");
        assert!(matches!(
            vars.expand("${input:tok}", "s", "env", true),
            Ok(Text::Input(id)) if id == "tok"
        ));
        for (text, named) in [
            ("${input:tok}", "input:tok"),
            ("x${input:tok}", "input:tok"),
            ("${env:UNSET}", "UNSET"),
            ("${workspaceFolderBasename}", "workspaceFolderBasename"),
        ] {
            let Err(failure) = vars.expand(text, "s", "args", false) else {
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
            user.expand("${workspaceFolder}", "s", "args", false)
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
        let Ok(Text::Plain(text)) = vars.expand(
            "$COPILOT_MCP_MODE/$HOME/${ZONE}/${UNSET:-d}/$",
            "s",
            "args",
            false,
        ) else {
            panic!("refused");
        };
        assert_eq!(text, "ro/$HOME/sth/d/$");
        let Err(failure) = vars.expand("$COPILOT_MCP_OTHER", "s", "args", false) else {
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
