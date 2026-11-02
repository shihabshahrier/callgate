//! The callgate command-line tool.

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Read, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callgate::config::{self, Diagnostic, SecretsSettings, Summary};
use callgate::secrets::{Backend, ExposeSecret, SecretName, SecretString};
use callgate::serve::FrontEnd;
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use zeroize::Zeroizing;

/// The file `callgate check` reads when no FILE is given.
const DEFAULT_CONFIG: &str = "callgate.toml";

/// At most this many problems are printed; the rest are counted.
const MAX_SHOWN: usize = 50;

mod init;

const INIT_HELP: &str = "\
Reads Claude Code (~/.claude.json and ./.mcp.json) and Cursor (~/.cursor/mcp.json
and ./.cursor/mcp.json). Each literal value in a server's env, and a bearer
token in its Authorization header, becomes a secret named <server>-<key> in the
--secrets store, referenced as secret:<name>; values are never printed. Before a
client file changes, it is copied to <file>.callgate-<time>.bak, readable only
by you because it holds the original's tokens.

Only the mcpServers sections of a client file change, so what the client writes
elsewhere in it meanwhile is kept. --undo puts the original servers back from the
backups and leaves the rest of each file as it is now; if the servers changed
since init, it changes nothing and names the backup.

Exit status:
  0  imported (with --dry-run: nothing changed; with --undo: restored)
  1  nothing to import, the config exists, a secret is missing from the env or
     file store, a file could not be changed (and nothing else was), or (with
     --undo) the servers changed since init
  2  usage error";

const CHECK_EXIT_STATUS: &str = "\
Exit status:
  0  the file is a valid config
  1  the file is not a valid config, or cannot be read
  2  usage error";

const SERVE_EXIT_STATUS: &str = "\
Config: the first of --config FILE, $CALLGATE_CONFIG, ./callgate.toml and
callgate/callgate.toml in the user config directory. It refuses to start if
the file is not a valid config.

Exit status:
  0  the client closed stdin (--stdio), or the server was stopped (--http)
  1  the config is not valid, or the server could not start or failed
  2  usage error";

const SECRETS_HELP: &str = "\
The store is the [secrets] backend of the config (the first of --config FILE,
$CALLGATE_CONFIG, ./callgate.toml and callgate/callgate.toml in the user config
directory), or the keychain when there is no config. Values are never printed,
and never taken from the command line.

Exit status:
  0  done
  1  the store refused, or the config is not valid
  2  usage error";

/// The longest secret value `secrets set` reads from stdin.
const MAX_SECRET_BYTES: u64 = 64 * 1024;

fn cli() -> Command {
    Command::new("callgate")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Code mode with one gate for every MCP tool call")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("check")
                .about("Validate a callgate.toml; starts no servers and resolves no secrets")
                .arg(
                    Arg::new("file")
                        .value_name("FILE")
                        .help("The config file to check [default: ./callgate.toml]")
                        .value_parser(value_parser!(PathBuf)),
                )
                .after_help(CHECK_EXIT_STATUS),
        )
        .subcommand(
            Command::new("init")
                .about(
                    "Import the MCP servers of Claude Code and Cursor into a new callgate.toml, \
                     and point the clients at callgate",
                )
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue)
                        .help("Print the servers, secrets and files it would import and change; change nothing"),
                )
                .arg(
                    Arg::new("undo")
                        .long("undo")
                        .action(ArgAction::SetTrue)
                        .conflicts_with_all(["dry-run", "client", "secrets", "config"])
                        .help("Put back the servers the last init replaced, from its backups"),
                )
                .arg(
                    Arg::new("client")
                        .long("client")
                        .value_name("CLIENT")
                        .value_parser(["claude-code", "cursor"])
                        .help("Import from this client only [default: every client with a config]"),
                )
                .arg(
                    Arg::new("secrets")
                        .long("secrets")
                        .value_name("STORE")
                        .value_parser(["keychain", "env", "file"])
                        .default_value("keychain")
                        .help("Where the secrets go; written as [secrets] backend"),
                )
                .arg(
                    Arg::new("config")
                        .long("config")
                        .value_name("FILE")
                        .value_parser(value_parser!(PathBuf))
                        .help("Where to write the config [default: ./callgate.toml]"),
                )
                .after_help(INIT_HELP),
        )
        .subcommand(
            Command::new("serve")
                .about("Run the MCP front end, on stdio (the default) or Streamable HTTP")
                .arg(
                    Arg::new("config")
                        .long("config")
                        .value_name("FILE")
                        .value_parser(value_parser!(PathBuf))
                        .help("The config file [default: see below]"),
                )
                .arg(
                    Arg::new("stdio")
                        .long("stdio")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("http")
                        .help("Serve one MCP client on stdin and stdout (the default)"),
                )
                .arg(
                    Arg::new("http")
                        .long("http")
                        .value_name("ADDR")
                        .value_parser(value_parser!(SocketAddr))
                        .help(
                            "Serve Streamable HTTP on ADDR, a loopback address such as \
                             127.0.0.1:8080 (port 0 picks a free one); the first stdout \
                             line is `listening <url>`",
                        ),
                )
                .after_help(SERVE_EXIT_STATUS),
        )
        .subcommand(
            Command::new("secrets")
                .about("Manage secrets in the configured store; values are never printed")
                .subcommand_required(true)
                .arg(
                    Arg::new("config")
                        .long("config")
                        .value_name("FILE")
                        .value_parser(value_parser!(PathBuf))
                        .global(true)
                        .help("The config file [default: see below]"),
                )
                .after_help(SECRETS_HELP)
                .subcommand(
                    Command::new("set")
                        .about("Store a secret; the value is read from stdin, never from the command line")
                        .arg(Arg::new("name").value_name("NAME").required(true))
                        .arg(json_flag())
                        // Caught here so the value is refused without being echoed.
                        .arg(
                            Arg::new("value")
                                .num_args(1..)
                                .trailing_var_arg(true)
                                .allow_hyphen_values(true)
                                .hide(true),
                        ),
                )
                .subcommand(
                    Command::new("list")
                        .about("List the secrets in the store (names only)")
                        .arg(json_flag()),
                )
                .subcommand(
                    Command::new("rm")
                        .about("Remove a secret")
                        .arg(Arg::new("name").value_name("NAME").required(true))
                        .arg(json_flag()),
                ),
        )
}

/// `--json` (DX-001): one JSON document on stdout, also on failure.
fn json_flag() -> Arg {
    Arg::new("json")
        .long("json")
        .action(ArgAction::SetTrue)
        .help("Print one JSON document on stdout, also on failure (docs/reference/cli.md)")
}

fn main() -> ExitCode {
    let matches = cli().get_matches();
    match matches.subcommand() {
        Some(("check", args)) => match args.get_one::<PathBuf>("file") {
            Some(file) => check(file, false),
            None => check(Path::new(DEFAULT_CONFIG), true),
        },
        Some(("serve", args)) => match args.get_one::<SocketAddr>("http").copied() {
            Some(address) if !address.ip().is_loopback() => {
                eprintln!(
                    "callgate serve: error: --http {address} is not a loopback address; use \
                     127.0.0.1 or ::1 (callgate does not authenticate its clients yet)"
                );
                ExitCode::from(2)
            }
            http => serve(
                args.get_one::<PathBuf>("config").map(PathBuf::as_path),
                http,
            ),
        },
        Some(("secrets", args)) => secrets(args),
        Some(("init", args)) => init::run(&init::Options {
            dry_run: args.get_flag("dry-run"),
            undo: args.get_flag("undo"),
            client: args
                .get_one::<String>("client")
                .and_then(|flag| init::Client::parse(flag)),
            store: args
                .get_one::<String>("secrets")
                .and_then(|flag| init::Store::parse(flag))
                .unwrap_or(init::Store::Keychain),
            config: args.get_one::<PathBuf>("config").cloned(),
        }),
        _ => unreachable!("clap requires a known subcommand"),
    }
}

/// `callgate check [FILE]`: exit 0 when valid, 1 when not (or unreadable).
fn check(path: &Path, default: bool) -> ExitCode {
    let name = path.display().to_string();
    match load(
        path,
        default,
        "run `callgate check <FILE>` to check a config elsewhere",
    ) {
        Some(summary) => {
            println!(
                "{name}: ok ({}, {})",
                plural(summary.servers, "server"),
                plural(summary.rules, "rule")
            );
            ExitCode::SUCCESS
        }
        None => ExitCode::FAILURE,
    }
}

/// Reads and checks the config at `path`; on a problem, reports it on stderr
/// and returns `None`. `default` says `path` was not given on the command
/// line; `missing_hint` is the hint when that default file does not exist.
fn load(path: &Path, default: bool, missing_hint: &str) -> Option<Summary> {
    let name = path.display().to_string();
    let bytes = match config::read_config(path) {
        Ok(bytes) => bytes,
        Err(err) if default && err.kind() == io::ErrorKind::NotFound => {
            eprintln!("{name}: error: there is no {DEFAULT_CONFIG} in the current directory");
            eprintln!("  hint: {missing_hint}");
            return None;
        }
        Err(err) => {
            eprintln!("{name}: error: cannot read the file: {err}");
            return None;
        }
    };
    match config::check(path, &bytes) {
        Ok(summary) => {
            for warning in &summary.warnings {
                eprint!("{}", render(&name, warning, "warning"));
            }
            Some(summary)
        }
        Err(diagnostics) => {
            eprint!("{}", render_all(&name, &diagnostics));
            None
        }
    }
}

/// `callgate serve [--stdio | --http <ADDR>]`: the MCP front end, on stdio
/// until the client closes stdin, or on HTTP until a stop signal. Stdout
/// carries only protocol messages (stdio) or the `listening <url>` line
/// (HTTP); everything else goes to stderr.
fn serve(config: Option<&Path>, http: Option<SocketAddr>) -> ExitCode {
    let path = match config::discover(config) {
        Ok((path, _)) => path,
        Err(looked) => {
            let looked: Vec<String> = looked.iter().map(|p| p.display().to_string()).collect();
            eprintln!(
                "callgate serve: error: no config found; looked for {}",
                looked.join(" and ")
            );
            eprintln!("  hint: pass `--config <FILE>`, or set CALLGATE_CONFIG");
            return ExitCode::FAILURE;
        }
    };
    if load(&path, false, "").is_none() {
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("callgate serve: error: cannot start the async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    // EXP-002 and EXP-003 fill in the tools callgate exposes.
    let front = FrontEnd::new(Vec::new());
    let served = runtime.block_on(async move {
        match http {
            None => front.serve_stdio().await,
            Some(address) => {
                let server = front.serve_http(address).await?;
                println!("listening {}", server.url());
                let _ = io::stdout().flush();
                stop_signal().await;
                server.shutdown().await
            }
        }
    });
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("callgate serve: error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Resolves on Ctrl-C, or on SIGTERM where there is one.
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Why `callgate secrets` failed: a code (the store's, or one of the
/// command's own), the message, and the exit status.
struct SecretsFailure {
    code: &'static str,
    message: String,
    hint: Option<&'static str>,
    exit: u8,
}

impl SecretsFailure {
    fn new(code: &'static str, message: impl Into<String>, exit: u8) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            exit,
        }
    }
}

impl From<callgate::secrets::SecretError> for SecretsFailure {
    fn from(error: callgate::secrets::SecretError) -> Self {
        Self::new(error.code(), error.to_string(), 1)
    }
}

/// `callgate secrets set|list|rm`. With `--json`, stdout gets one JSON
/// document whatever happens: on failure,
/// `{"backend", "name", "error": {"code", "message"}}`, and the message for
/// people still goes to stderr.
fn secrets(args: &ArgMatches) -> ExitCode {
    let Some((command, sub)) = args.subcommand() else {
        unreachable!("clap requires a secrets subcommand");
    };
    let json = sub.get_flag("json");
    let name = sub.try_get_one::<String>("name").ok().flatten().cloned();
    let mut backend_name = None;
    match run_secrets(command, sub, args, &mut backend_name) {
        Ok(action) => {
            if let (Some(action), true) = (action, json) {
                println!(
                    "{}",
                    serde_json::json!({ "backend": backend_name, "name": name, "action": action })
                );
            }
            ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("callgate secrets {command}: error: {}", failure.message);
            if let Some(hint) = failure.hint {
                eprintln!("  hint: {hint}");
            }
            if json {
                let mut document = serde_json::json!({
                    "backend": backend_name,
                    "error": { "code": failure.code, "message": failure.message },
                });
                if command != "list" {
                    document["name"] = serde_json::json!(name);
                }
                println!("{document}");
            }
            ExitCode::from(failure.exit)
        }
    }
}

/// The work of [`secrets`]: what `set` or `rm` did (`stored`, `removed`),
/// or `None` for `list`, which prints its own result. `backend_name` is
/// filled in once the store is known.
fn run_secrets(
    command: &str,
    sub: &ArgMatches,
    args: &ArgMatches,
    backend_name: &mut Option<&'static str>,
) -> Result<Option<&'static str>, SecretsFailure> {
    if command == "set" && sub.get_many::<String>("value").is_some() {
        return Err(SecretsFailure {
            hint: Some("pipe it in: `printf '%s' \"$VALUE\" | callgate secrets set <NAME>`"),
            ..SecretsFailure::new(
                "value_on_command_line",
                "a secret's value is read from stdin, never from the command line, where \
                 shell history and other users can see it",
                2,
            )
        });
    }
    let name = match sub.try_get_one::<String>("name").ok().flatten() {
        Some(text) => Some(SecretName::parse(text).map_err(|error| SecretsFailure {
            exit: 2,
            ..error.into()
        })?),
        None => None,
    };
    let settings = secrets_settings(args.get_one::<PathBuf>("config").map(PathBuf::as_path))
        .ok_or_else(|| {
            SecretsFailure::new("invalid_config", "the config is not valid (see above)", 1)
        })?;
    let backend = callgate::secrets::open(&settings)?;
    *backend_name = Some(backend.store().backend());
    match (command, name) {
        ("list", _) => {
            print_secrets(&backend, sub.get_flag("json"))?;
            Ok(None)
        }
        ("set", Some(name)) => {
            let value = read_secret_value(&name)?;
            block_on(backend.store().put(&name, None, value))?;
            Ok(Some("stored"))
        }
        ("rm", Some(name)) => {
            block_on(backend.store().delete(&name, None))?;
            Ok(Some("removed"))
        }
        _ => unreachable!("clap requires NAME for set and rm"),
    }
}

/// The `[secrets]` settings of the discovered config, or the defaults when
/// there is none; `None` (after reporting) when the config is not valid.
fn secrets_settings(flag: Option<&Path>) -> Option<SecretsSettings> {
    let Ok((path, _)) = config::discover(flag) else {
        return Some(config::secrets_settings(b""));
    };
    let name = path.display().to_string();
    let bytes = match config::read_config(&path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("{name}: error: cannot read the file: {err}");
            return None;
        }
    };
    match config::check(&path, &bytes) {
        Ok(_) => Some(config::secrets_settings(&bytes)),
        Err(diagnostics) => {
            eprint!("{}", render_all(&name, &diagnostics));
            None
        }
    }
}

/// The secrets of `backend`, by name (or variable, for `env`), never values.
fn print_secrets(backend: &Backend, json: bool) -> Result<(), SecretsFailure> {
    let (kind, entries): (&str, Vec<String>) = match backend {
        Backend::Keychain(keychain) => (
            "name",
            keychain.names()?.iter().map(ToString::to_string).collect(),
        ),
        Backend::Env(env) => ("variable", env.variables().map(str::to_owned).collect()),
        Backend::File(file) => ("name", file.names().map(ToString::to_string).collect()),
    };
    let backend_name = backend.store().backend();
    if json {
        let secrets: Vec<serde_json::Value> = entries
            .iter()
            .map(|entry| serde_json::json!({ kind: entry }))
            .collect();
        println!(
            "{}",
            serde_json::json!({ "backend": backend_name, "secrets": secrets })
        );
    } else {
        for entry in &entries {
            println!("{entry}\t{backend_name}");
        }
    }
    Ok(())
}

/// The value for `name`: asked for without echo when stdin is a terminal,
/// otherwise read from stdin without its final newline. An empty value is
/// refused.
fn read_secret_value(name: &SecretName) -> Result<SecretString, SecretsFailure> {
    let unreadable = |message: String| SecretsFailure::new("unreadable_value", message, 1);
    let stdin = io::stdin();
    if stdin.is_terminal() {
        let value = rpassword::prompt_password(format!("value for secret `{name}` (not shown): "))
            .map(SecretString::from)
            .map_err(|error| {
                unreadable(format!(
                    "cannot read the value for `{name}` from the terminal: {error}"
                ))
            })?;
        return refuse_empty(name, value);
    }
    // The buffer holds the limit and one more byte from the start, so it never
    // grows (growing would free a copy of the value unzeroed), and it is
    // zeroed when dropped, on every path: too large, not UTF-8, or read.
    let limit = usize::try_from(MAX_SECRET_BYTES).unwrap_or(usize::MAX);
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit.saturating_add(1)));
    stdin
        .lock()
        .take(MAX_SECRET_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            unreadable(format!(
                "cannot read the value for `{name}` from stdin: {error}"
            ))
        })?;
    if bytes.len() as u64 > MAX_SECRET_BYTES {
        return Err(unreadable(format!(
            "the value for `{name}` on stdin is larger than 64 KiB"
        )));
    }
    let value = secret_from_bytes(name, &bytes)?;
    refuse_empty(name, value)
}

/// `bytes` as a secret, without its final newline (`\n` or `\r\n`). The
/// value is copied out at its exact length, so making the `SecretString`
/// does not reallocate and leave a copy behind; `bytes` stays the caller's
/// to zero.
fn secret_from_bytes(name: &SecretName, bytes: &[u8]) -> Result<SecretString, SecretsFailure> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        SecretsFailure::new(
            "unreadable_value",
            format!("the value for `{name}` on stdin is not UTF-8"),
            1,
        )
    })?;
    let text = match text.strip_suffix('\n') {
        Some(line) => line.strip_suffix('\r').unwrap_or(line),
        None => text,
    };
    Ok(SecretString::from(text.to_owned()))
}

fn refuse_empty(name: &SecretName, value: SecretString) -> Result<SecretString, SecretsFailure> {
    if value.expose_secret().is_empty() {
        return Err(SecretsFailure::new(
            "empty_value",
            format!("the value for `{name}` is empty"),
            1,
        ));
    }
    Ok(value)
}

/// Runs a store operation to completion on a small runtime.
fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a current-thread runtime starts")
        .block_on(future)
}

/// The first [`MAX_SHOWN`] problems, then how many more there are.
fn render_all(name: &str, diagnostics: &[Diagnostic]) -> String {
    let mut out: String = diagnostics
        .iter()
        .take(MAX_SHOWN)
        .map(|d| render(name, d, "error"))
        .collect();
    if diagnostics.len() > MAX_SHOWN {
        let more = diagnostics.len() - MAX_SHOWN;
        let noun = if more == 1 { "error" } else { "errors" };
        let _ = writeln!(out, "{name}: and {more} more {noun}");
    }
    out
}

/// `<file>:<line>:<column>: <severity>: <message>`, then the hint on its own
/// line. `<file>` is the included file the problem is in, or else `name`.
fn render(name: &str, diagnostic: &Diagnostic, severity: &str) -> String {
    let included = diagnostic.file.as_ref().map(|f| f.display().to_string());
    let name = included.as_deref().unwrap_or(name);
    let mut out = match diagnostic.position {
        Some(at) => format!(
            "{name}:{}:{}: {severity}: {}\n",
            at.line, at.column, diagnostic.message
        ),
        None => format!("{name}: {severity}: {}\n", diagnostic.message),
    };
    if let Some(hint) = &diagnostic.hint {
        let _ = writeln!(out, "  hint: {hint}");
    }
    out
}

fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use callgate::config::Position;

    fn diagnostics(count: usize) -> Vec<Diagnostic> {
        (1..=count)
            .map(|line| Diagnostic {
                file: None,
                position: Some(Position { line, column: 1 }),
                message: format!("problem {line}"),
                hint: None,
            })
            .collect()
    }

    #[test]
    fn dx_001_check_shows_at_most_50_errors() {
        let text = render_all("c.toml", &diagnostics(53));
        assert_eq!(text.lines().count(), 51);
        assert!(text.contains("c.toml:50:1: error: problem 50\n"), "{text}");
        assert!(!text.contains("problem 51"), "{text}");
        assert!(text.ends_with("c.toml: and 3 more errors\n"), "{text}");
    }

    /// CRD-001: the value read from stdin loses one final newline, and only
    /// that; bytes that are not UTF-8 are refused by name, not shown.
    #[test]
    fn crd_001_a_piped_value_loses_only_its_final_newline() {
        let name = SecretName::parse("github-readonly").expect("name");
        for (piped, value) in [
            (&b"tok3n\n"[..], "tok3n"),
            (b"tok3n\r\n", "tok3n"),
            (b"tok3n\n\n", "tok3n\n"),
            (b"tok3n", "tok3n"),
        ] {
            let Ok(secret) = secret_from_bytes(&name, piped) else {
                panic!("{value:?} is UTF-8");
            };
            assert_eq!(secret.expose_secret(), value);
        }
        let failure = secret_from_bytes(&name, b"\xff\xfesecret").expect_err("not UTF-8");
        assert_eq!(failure.code, "unreadable_value");
        assert!(!failure.message.contains("secret\""), "{}", failure.message);
    }

    #[test]
    fn dx_001_check_shows_50_errors_without_a_count() {
        let text = render_all("c.toml", &diagnostics(50));
        assert_eq!(text.lines().count(), 50);
        assert!(!text.contains("more"), "{text}");
    }
}
