//! The callgate command-line tool.

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Read, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callgate::config::{self, Diagnostic, SecretsSettings, Summary};
use callgate::secrets::{Backend, SecretName, SecretStore, SecretString};
use callgate::serve::FrontEnd;
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};

/// The file `callgate check` reads when no FILE is given.
const DEFAULT_CONFIG: &str = "callgate.toml";

/// At most this many problems are printed; the rest are counted.
const MAX_SHOWN: usize = 50;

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
                        .arg(
                            Arg::new("json")
                                .long("json")
                                .action(ArgAction::SetTrue)
                                .help("Print one JSON document on stdout"),
                        ),
                )
                .subcommand(
                    Command::new("rm")
                        .about("Remove a secret")
                        .arg(Arg::new("name").value_name("NAME").required(true)),
                ),
        )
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

/// `callgate secrets set|list|rm`.
fn secrets(args: &ArgMatches) -> ExitCode {
    let Some((command, sub)) = args.subcommand() else {
        unreachable!("clap requires a secrets subcommand");
    };
    if command == "set" && sub.get_many::<String>("value").is_some() {
        eprintln!(
            "callgate secrets set: error: a secret's value is read from stdin, never from the \
             command line, where shell history and other users can see it"
        );
        eprintln!("  hint: pipe it in: `printf '%s' \"$VALUE\" | callgate secrets set <NAME>`");
        return ExitCode::from(2);
    }
    let name = match sub.try_get_one::<String>("name").ok().flatten() {
        Some(text) => match SecretName::parse(text) {
            Ok(name) => Some(name),
            Err(error) => {
                eprintln!("callgate secrets {command}: error: {error}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let Some(settings) = secrets_settings(args.get_one::<PathBuf>("config").map(PathBuf::as_path))
    else {
        return ExitCode::FAILURE;
    };
    let backend = match callgate::secrets::open(&settings) {
        Ok(backend) => backend,
        Err(error) => {
            eprintln!("callgate secrets {command}: error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = match (command, name) {
        ("list", _) => {
            print_secrets(&backend, sub.get_flag("json"));
            Ok(())
        }
        ("set", Some(name)) => read_secret_value().and_then(|value| {
            block_on(store(&backend).put(&name, None, value)).map_err(|e| e.to_string())
        }),
        ("rm", Some(name)) => {
            block_on(store(&backend).delete(&name, None)).map_err(|e| e.to_string())
        }
        _ => unreachable!("clap requires NAME for set and rm"),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("callgate secrets {command}: error: {error}");
            ExitCode::FAILURE
        }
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

fn store(backend: &Backend) -> &dyn SecretStore {
    match backend {
        Backend::Env(store) => store,
        Backend::File(store) => store,
    }
}

/// The secrets of `backend`, by name (or variable, for `env`), never values.
fn print_secrets(backend: &Backend, json: bool) {
    let (kind, entries): (&str, Vec<String>) = match backend {
        Backend::Env(env) => ("variable", env.variables().map(str::to_owned).collect()),
        Backend::File(file) => ("name", file.names().map(ToString::to_string).collect()),
    };
    let backend_name = store(backend).backend();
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
}

/// The value piped on stdin, without its final newline. A terminal is
/// refused: the value would be echoed as it is typed.
fn read_secret_value() -> Result<SecretString, String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err(
            "stdin is a terminal, which would show the value as you type it; pipe it in \
             instead: `printf '%s' \"$VALUE\" | callgate secrets set <NAME>`"
                .into(),
        );
    }
    let mut bytes = Vec::new();
    stdin
        .lock()
        .take(MAX_SECRET_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read the value from stdin: {error}"))?;
    if bytes.len() as u64 > MAX_SECRET_BYTES {
        return Err("the value on stdin is larger than 64 KiB".into());
    }
    let mut value =
        String::from_utf8(bytes).map_err(|_| "the value on stdin is not UTF-8".to_owned())?;
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    Ok(SecretString::from(value))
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

    #[test]
    fn dx_001_check_shows_50_errors_without_a_count() {
        let text = render_all("c.toml", &diagnostics(50));
        assert_eq!(text.lines().count(), 50);
        assert!(!text.contains("more"), "{text}");
    }
}
