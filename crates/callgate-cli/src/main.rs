//! The callgate command-line tool.

// Every write goes through `output` (#155): a stray `print!` would panic on
// a closed stdout.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Read, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callgate::config::{self, Diagnostic, SecretsSettings};
use callgate::secrets::{Backend, ExposeSecret, SecretName, SecretString};
use callgate::serve::{Redaction, Service};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use zeroize::Zeroizing;

/// The file `callgate check` reads when no FILE is given.
const DEFAULT_CONFIG: &str = "callgate.toml";

/// At most this many problems are printed; the rest are counted.
const MAX_SHOWN: usize = 50;

// What the CLI prints goes through `output` (#155): a closed stdout or
// stderr ends the command quietly with 141, not a panic. `print!`,
// `println!`, `eprint!` and `eprintln!` are not used.

/// `print!`, to stdout through [`output::stdout`].
macro_rules! out {
    ($($arg:tt)*) => {
        $crate::output::stdout(format_args!($($arg)*))
    };
}

/// `println!`, to stdout through [`output::stdout`].
macro_rules! outln {
    () => {
        $crate::output::stdout(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::output::stdout(format_args!("{}\n", format_args!($($arg)*)))
    };
}

/// `eprint!`, to stderr through [`output::stderr`].
macro_rules! err {
    ($($arg:tt)*) => {
        $crate::output::stderr(format_args!($($arg)*))
    };
}

/// `eprintln!`, to stderr through [`output::stderr`].
macro_rules! errln {
    () => {
        $crate::output::stderr(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::output::stderr(format_args!("{}\n", format_args!($($arg)*)))
    };
}

mod approvals;
mod bench;
mod codes;
mod doctor;
mod escape;
mod grants;
mod init;
mod logs;
mod output;
mod panic;
mod policy;
#[cfg(unix)]
mod reexec;
mod replay;
mod runs;
mod runtime;
mod tools;

const INIT_HELP: &str = "\
Reads Claude Code (~/.claude.json and ./.mcp.json), Cursor (~/.cursor/mcp.json
and ./.cursor/mcp.json), Claude Desktop (Claude/claude_desktop_config.json in
the user config directory), Codex ($CODEX_HOME/config.toml, ~/.codex by
default, and ./.codex/config.toml), VS Code (./.vscode/mcp.json, the
profile's Code/User/mcp.json, the Copilot file $COPILOT_HOME/mcp-config.json,
~/.copilot by default, and ./.mcp.json) and goose (config.yaml in
$GOOSE_PATH_ROOT/config, else in $XDG_CONFIG_HOME/goose, ~/.config/goose by
default, or %APPDATA%\\Block\\goose\\config on Windows). A file that several
programs read is read and changed once.

Each literal value in a server's env, and every header value, becomes a secret
named <server>-<key> in the --secrets store, referenced as secret:<name>: a
bearer token in Authorization goes to the server's auth, and other headers to
its headers. Values are never printed. Env values shorter than 4 characters
stay literal and are listed by name; a header value that short stops the
import. A VS Code input (${input:<id>}) or a goose env_keys entry becomes a
secret the store must hold before init goes on. Before a client file changes,
it is copied to <file>.callgate-<time>.bak, readable only by you because it
holds the original's tokens.

Only the imported entries of a client file change: one callgate entry takes
their place, and everything else in the file, comments included, keeps its
bytes. --undo puts the original entries back from the backups, in their order
at the callgate entry's place, and leaves the rest of each file as it is now;
if the servers changed since init, it changes nothing and names the backup.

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

Stdout carries the protocol (--stdio) or the `listening <url>` line (--http).
Logs go to stderr, redacted: --log-level sets the level (--quiet means error),
CALLGATE_LOG overrides it with EnvFilter directives, --json writes one JSON
object per line, and --color applies to text lines. No level logs argument
values, results or tool descriptions; other crates log at most warn.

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
        // DX-001: the output flags every command takes (docs/reference/cli.md).
        .arg(
            Arg::new("json")
                .long("json")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Print one JSON document on stdout, also on failure (docs/reference/cli.md)"),
        )
        .arg(
            Arg::new("quiet")
                .long("quiet")
                .short('q')
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Print nothing on stdout on success; problems still go to stderr"),
        )
        .arg(
            Arg::new("color")
                .long("color")
                .value_name("WHEN")
                .global(true)
                .value_parser(["auto", "always", "never"])
                .default_value("auto")
                .hide_possible_values(true)
                .help("Color messages: auto (on a terminal, unless NO_COLOR is set), always or never"),
        )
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
                    "Import the MCP servers of your MCP clients into a new callgate.toml, and \
                     point the clients at callgate",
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
                        .value_parser(["claude-code", "cursor", "claude-desktop", "codex", "vscode", "goose"])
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
                .arg(
                    Arg::new("log-level")
                        .long("log-level")
                        .value_name("LEVEL")
                        .value_parser(logs::LEVELS)
                        .help("How much to log on stderr [default: info; --quiet: error]"),
                )
                .after_help(SERVE_EXIT_STATUS),
        )
        .subcommand(doctor::command())
        .subcommand(runs::command())
        .subcommand(replay::command())
        .subcommand(approvals::command())
        .subcommand(grants::command())
        .subcommand(tools::command())
        .subcommand(policy::command())
        .subcommand(bench::command())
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
                    Command::new("list").about("List the secrets in the store (names only)"),
                )
                .subcommand(
                    Command::new("rm")
                        .about("Remove a secret")
                        .arg(Arg::new("name").value_name("NAME").required(true)),
                ),
        )
}

/// A backstop (EXE-003, #422): when `main` returns while something still
/// holds a worker's directory, such as a task the runtime's background
/// shutdown leaves running, the process's scratch homes are removed anyway.
struct ReleaseScratch;

impl Drop for ReleaseScratch {
    fn drop(&mut self) {
        callgate::release_scratch();
    }
}

fn main() -> ExitCode {
    let _scratch = ReleaseScratch;
    // A panic's message is redacted of the secrets loaded (#43).
    panic::install();
    let status = command();
    // A write failed on another thread: its exit gives the status (#853).
    output::wait_if_ending();
    status
}

/// Runs the command the arguments name.
fn command() -> ExitCode {
    // Help, `--version` and usage errors go through `output` too, so a
    // closed stdout or stderr exits 141 there as well (#161 review).
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // What follows `bench run` or `bench report` is the harness's (#40).
    if let Some(matches) = bench::passed_on(cli(), &argv)
        && let Some(args) = matches.subcommand_matches("bench")
    {
        return bench::run(args, Output::from(&matches));
    }
    let matches = match cli().try_get_matches_from(argv) {
        Ok(matches) => matches,
        Err(error) => {
            let rendered = error.render();
            // As clap colors on its own: on a terminal, unless NO_COLOR is set.
            let color = |terminal: bool| {
                terminal && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
            };
            if error.use_stderr() {
                if color(io::stderr().is_terminal()) {
                    err!("{}", rendered.ansi());
                } else {
                    err!("{rendered}");
                }
            } else if color(io::stdout().is_terminal()) {
                out!("{}", rendered.ansi());
            } else {
                out!("{rendered}");
            }
            return ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(2));
        }
    };
    let output = Output::from(&matches);
    match matches.subcommand() {
        Some(("check", args)) => match args.get_one::<PathBuf>("file") {
            Some(file) => check(file, false, output),
            None => check(Path::new(DEFAULT_CONFIG), true, output),
        },
        Some(("serve", args)) => match args.get_one::<SocketAddr>("http").copied() {
            Some(address) if !address.ip().is_loopback() => {
                errln!(
                    "callgate serve: {}: --http {address} is not a loopback address; use \
                     127.0.0.1 or ::1 (callgate does not authenticate its clients yet)",
                    output.label("error")
                );
                ExitCode::from(2)
            }
            http => {
                let level = match args.get_one::<String>("log-level") {
                    Some(level) => level.clone(),
                    None if output.quiet => "error".to_owned(),
                    None => "info".to_owned(),
                };
                let logging = logs::Settings {
                    level,
                    json: output.json,
                    color: output.color && !output.json,
                };
                serve(
                    args.get_one::<PathBuf>("config").map(PathBuf::as_path),
                    http,
                    output,
                    &logging,
                )
            }
        },
        Some(("secrets", args)) => secrets(args, output),
        Some(("doctor", args)) => doctor::run(args, output),
        Some(("runs", args)) => runs::run(args, output),
        Some(("replay", args)) => replay::run(args, output),
        Some(("approvals", args)) => approvals::run(args, output),
        Some(("grants", args)) => grants::run(args, output),
        Some(("tools", args)) => tools::run(args, output),
        Some(("policy", args)) => policy::run(args, output),
        Some(("init", args)) => init::run(
            &init::Options {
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
            },
            output,
        ),
        _ => unreachable!("clap requires a known subcommand"),
    }
}

/// The output flags every command takes (DX-001).
#[derive(Debug, Clone, Copy)]
struct Output {
    /// `--json`: one JSON document on stdout, whatever happens.
    json: bool,
    /// `--quiet`: nothing on stdout on success.
    quiet: bool,
    /// Whether messages on stderr are colored: `--color always`, or `auto` on
    /// a terminal when `NO_COLOR` is unset or empty.
    color: bool,
}

impl Output {
    fn from(matches: &ArgMatches) -> Self {
        let color = match matches.get_one::<String>("color").map(String::as_str) {
            Some("always") => true,
            Some("never") => false,
            _ => {
                std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
                    && io::stderr().is_terminal()
            }
        };
        Self {
            json: matches.get_flag("json"),
            quiet: matches.get_flag("quiet"),
            color,
        }
    }

    /// `label` (`error`, `warning` or `hint`) as it starts a message, in its
    /// color when color is on.
    fn label(self, label: &str) -> String {
        self.label_as(label, label)
    }

    /// `text` in the color of `label` (`error`, `warning` or `hint`), when
    /// color is on.
    fn label_as(self, label: &str, text: &str) -> String {
        if !self.color {
            return text.to_owned();
        }
        let code = match label {
            "error" => "1;31",
            "warning" => "1;33",
            _ => "1;36",
        };
        format!("\x1b[{code}m{text}\x1b[0m")
    }
}

/// `callgate check [FILE]`: exit 0 when valid, 1 when not (or unreadable).
/// With `--json`, stdout gets one document (docs/reference/cli.md):
/// `{"file", "valid", "servers", "rules", "errors", "warnings"}`, and on
/// failure `error` (`config_invalid` or `io_error`, #108).
fn check(path: &Path, default: bool, output: Output) -> ExitCode {
    let name = path.display().to_string();
    let unreadable = |message: String, hint: Option<String>| {
        let diagnostic = Diagnostic {
            file: None,
            position: None,
            message,
            hint,
        };
        err!("{}", render(&name, &diagnostic, "error", output));
        if output.json {
            let error = (codes::IO_ERROR, diagnostic.message.clone());
            print_check_json(&name, None, &[diagnostic], &[], Some(error));
        }
        ExitCode::FAILURE
    };
    let bytes = match config::read_config(path) {
        Ok(bytes) => bytes,
        Err(err) if default && err.kind() == io::ErrorKind::NotFound => {
            return unreadable(
                format!("there is no {DEFAULT_CONFIG} in the current directory"),
                Some("run `callgate check <FILE>` to check a config elsewhere".into()),
            );
        }
        Err(err) => return unreadable(format!("cannot read the file: {err}"), None),
    };
    match config::check(path, &bytes) {
        Ok(summary) => {
            let cwd = std::env::current_dir().unwrap_or_default();
            let home = config::home();
            let protected = config::load(path, &bytes)
                .ok()
                .map(|loaded| callgate::protected::Protected::of(&loaded, &cwd, home.as_deref()));
            let mut warnings = summary.warnings.clone();
            // #584, the rulings 8128469216 and 8130926689: a macOS before
            // 15.4, or a build for another architecture than aarch64, bounds
            // no worker's address space.
            if let Some(unbounded) = callgate::doctor::unbounded_address_space() {
                warnings.push(Diagnostic {
                    file: None,
                    position: None,
                    message: unbounded.message,
                    hint: Some(unbounded.fix.to_owned()),
                });
            }
            // Rule 7 of the ruling on #309: a short protected name refuses
            // every call whose text holds its letters and digits.
            for (file, skeleton) in protected.iter().flat_map(|p| p.short_names()) {
                warnings.push(Diagnostic {
                    file: None,
                    position: None,
                    message: format!(
                        "the protected file `{}` has a short name: callgate refuses every \
                         call whose text holds `{skeleton}` once punctuation, spaces and case \
                         are removed, such as a note that mentions it",
                        file.display()
                    ),
                    hint: Some(format!(
                        "give it a name with at least {} letters and digits, such as one that \
                         starts with `callgate-`",
                        callgate::protected::SHORT_SKELETON
                    )),
                });
            }
            for warning in &warnings {
                err!("{}", render(&name, warning, "warning", output));
            }
            // #297 criterion 3: the paths `serve` refuses every call that
            // names, so an operator knows why one was refused.
            if let Some(protected) = &protected
                && !output.quiet
            {
                errln!(
                    "{name}: {}: protected paths: callgate refuses every call that names one \
                     of these files or directories, or a path under such a directory (its \
                     config, policy, lock, journal, secrets and state):",
                    output.label_as("hint", "note")
                );
                for listed in protected.listed() {
                    errln!("  {}", escape::line(&listed.display().to_string()));
                }
                if !protected.shared.is_empty() {
                    errln!(
                        "{name}: {}: these directories are shared with the project, so only \
                         callgate's own files in them are protected:",
                        output.label_as("hint", "note")
                    );
                    for shared in &protected.shared {
                        errln!(
                            "  {} ({})",
                            escape::line(&shared.dir.display().to_string()),
                            shared.what
                        );
                    }
                }
            }
            if output.json {
                print_check_json(&name, Some(&summary), &[], &warnings, None);
            } else if !output.quiet {
                // F3 of the review of #286: `rules` counts the operator's
                // own rules, so the presets loaded are named beside them.
                let presets = if summary.presets.is_empty() {
                    String::new()
                } else {
                    format!(", presets: {}", summary.presets.join(", "))
                };
                outln!(
                    "{name}: ok ({}, {}{presets})",
                    plural(summary.servers, "server"),
                    plural(summary.rules, "rule")
                );
            }
            ExitCode::SUCCESS
        }
        Err(diagnostics) => {
            err!("{}", render_all(&name, &diagnostics, output));
            if output.json {
                let message = format!(
                    "{name} is not a valid config: {}",
                    plural(diagnostics.len(), "error")
                );
                let error = (codes::CONFIG_INVALID, message);
                print_check_json(&name, None, &diagnostics, &[], Some(error));
            }
            ExitCode::FAILURE
        }
    }
}

/// `check`'s one JSON document: every problem, not only the first
/// [`MAX_SHOWN`], with its file, line, column, message and hint; and the
/// failure's code and message as `error`, when it failed.
fn print_check_json(
    name: &str,
    summary: Option<&config::Summary>,
    errors: &[Diagnostic],
    warnings: &[Diagnostic],
    error: Option<(&str, String)>,
) {
    let problem = |diagnostic: &Diagnostic| {
        serde_json::json!({
            "file": diagnostic
                .file
                .as_ref()
                .map_or_else(|| name.to_owned(), |file| file.display().to_string()),
            "line": diagnostic.position.map(|at| at.line),
            "column": diagnostic.position.map(|at| at.column),
            "message": diagnostic.message,
            "hint": diagnostic.hint,
        })
    };
    let mut document = serde_json::json!({
        "file": name,
        "valid": summary.is_some(),
        "servers": summary.map(|s| s.servers),
        "rules": summary.map(|s| s.rules),
        "presets": summary.map_or(&[][..], |s| s.presets.as_slice()),
        "errors": errors.iter().map(problem).collect::<Vec<_>>(),
        "warnings": warnings.iter().map(problem).collect::<Vec<_>>(),
    });
    if let Some((code, message)) = error {
        document["error"] = serde_json::json!({ "code": code, "message": message });
    }
    outln!("{}", escape::json(&document.to_string()));
}

/// The config file at `path`, or `None` once the problem is printed.
/// `default` says `path` was not given on the command line; `missing_hint`
/// is the hint when that default file does not exist.
fn read(path: &Path, default: bool, missing_hint: &str, output: Output) -> Option<Vec<u8>> {
    let name = path.display().to_string();
    let error = output.label("error");
    match config::read_config(path) {
        Ok(bytes) => Some(bytes),
        Err(err) if default && err.kind() == io::ErrorKind::NotFound => {
            errln!("{name}: {error}: there is no {DEFAULT_CONFIG} in the current directory");
            errln!("  {}: {missing_hint}", output.label("hint"));
            None
        }
        Err(err) => {
            errln!("{name}: {error}: cannot read the file: {err}");
            None
        }
    }
}

/// `callgate serve [--stdio | --http <ADDR>]`: the MCP front end, on stdio
/// until the client closes stdin, or on HTTP until a stop signal. Stdout
/// carries only protocol messages (stdio) or the `listening <url>` line
/// (HTTP); everything else goes to stderr. Stdout is the protocol's, so
/// `--json` and `--quiet` leave it alone; `--color` applies to stderr.
fn serve(
    config: Option<&Path>,
    http: Option<SocketAddr>,
    output: Output,
    logging: &logs::Settings,
) -> ExitCode {
    let error = output.label("error");
    // Before anything starts: no env-backend secret stays in serve's
    // exec-time environment, where another process of the same user could
    // read it (#111 on macOS, #312 on Linux).
    #[cfg(unix)]
    if let Err(message) = reexec::without_env_secrets() {
        errln!("callgate serve: {error}: {message}");
        return ExitCode::FAILURE;
    }
    let redaction = Redaction::default();
    if let Some(warning) = logs::install(logging, redaction.clone()) {
        errln!("callgate serve: {}: {warning}", output.label("warning"));
    }
    let path = match config::discover(config) {
        Ok((path, _)) => path,
        Err(looked) => {
            let looked: Vec<String> = looked.iter().map(|p| p.display().to_string()).collect();
            errln!(
                "callgate serve: {error}: no config found; looked for {}",
                looked.join(" and ")
            );
            errln!(
                "  {}: pass `--config <FILE>`, or set CALLGATE_CONFIG",
                output.label("hint")
            );
            return ExitCode::FAILURE;
        }
    };
    let name = path.display().to_string();
    let Some(bytes) = read(&path, false, "", output) else {
        return ExitCode::FAILURE;
    };
    let loaded = match config::load(&path, &bytes) {
        Ok(loaded) => loaded,
        Err(diagnostics) => {
            err!("{}", render_all(&name, &diagnostics, output));
            return ExitCode::FAILURE;
        }
    };
    for warning in &loaded.warnings {
        err!("{}", render(&name, warning, "warning", output));
    }
    let runtime = match crate::runtime::multi_thread() {
        Ok(runtime) => runtime,
        Err(err) => {
            errln!("callgate serve: {error}: cannot start the async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let servers: Vec<String> = loaded
        .servers
        .iter()
        .map(|server| server.name().to_owned())
        .collect();
    let surface = loaded.expose.as_str();
    let prompt = loaded.prompt.as_str();
    // The early end's line is written inside the runtime's block (#385).
    let label = error.clone();
    let served = runtime.block_on(async move {
        let service = Service::start_with(loaded, redaction)
            .await
            .map_err(|err| err.to_string())?;
        tracing::info!(
            config = %name,
            servers = ?servers,
            surface,
            prompt,
            "callgate serve started",
        );
        // The stop signals' handlers are in place before the load begins
        // (CON-001, 8250601740): a signal from now on stops `serve`, and its
        // stop stops the load before the servers it started.
        let mut signals = StopSignals::install();
        service.begin_load();
        let front = service.front_end();
        let mut first_end = service.first_end();
        // A task `serve` keeps for its whole life that ends before the stop
        // ends `serve` (#385): one line, its stop, and at most
        // `EARLY_END_DEADLINE` before the process ends with exit 1.
        let ended = std::sync::Mutex::new(false);
        // In a block of its own, so the future that borrows the service is
        // gone before `service.stop` takes it, on every way out.
        let served = {
            let stop_or_end = async {
                // The test hook `CALLGATE_TEST_PANIC=serving` (test-hooks
                // builds): a panic on the main thread while `serve` serves
                // (#385).
                callgate::secrets::test_panic_serving().await;
                // The test hook `CALLGATE_TEST_WRITE_RACE` (test-hooks
                // builds, #853): writes that fail at the same moment, from
                // threads of their own.
                output::race(callgate::test_write_race().await);
                match first_end.as_mut() {
                    Some(first) => tokio::select! {
                        _ = signals.wait() => {}
                        (name, panicked) = first.wait() => {
                            errln!(
                                "callgate serve: {label}: {}",
                                callgate::lifetime::ended_line(name, panicked)
                            );
                            *ended.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = true;
                            end_at_deadline();
                        }
                    },
                    None => {
                        signals.wait().await;
                    }
                }
                service.begin_stop();
            };
            match http {
                // On a signal the session is cancelled (#138, #140): calls in
                // flight get their answers if they finish within rmcp's 2 s
                // drain (when the client leaves instead, rmcp gives them up to
                // 5 s). Then `service.stop` ends the servers, which are in
                // process groups of their own, and flushes the journal. The
                // service is told first, so the calls it cancels are not taken
                // for clients that went away (#350).
                None => front.serve_stdio_until(stop_or_end).await,
                Some(address) => match front.serve_http(address).await {
                    Ok(server) => {
                        outln!("listening {}", server.url());
                        let _ = io::stdout().flush();
                        service.lifetime().add("the HTTP listener", server.ended());
                        stop_or_end.await;
                        server.shutdown().await
                    }
                    Err(err) => Err(err),
                },
            }
        };
        // The servers stop and the journal is flushed even when serving failed.
        let stopped = service.stop().await;
        if *ended
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            // Its line is written: exit 1, with no second line.
            return Ok(true);
        }
        served.map_err(|err| err.to_string())?;
        stopped.map_err(|err| err.to_string())?;
        Ok::<bool, String>(false)
    });
    // Everything that must finish (the servers' stop, the journal's flush)
    // did. Dropping the runtime would wait for its blocking threads, and
    // after a signal one is still reading stdin.
    runtime.shutdown_background();
    match served {
        Ok(false) => ExitCode::SUCCESS,
        Ok(true) => ExitCode::FAILURE,
        Err(err) => {
            errln!("callgate serve: {error}: {err}");
            ExitCode::FAILURE
        }
    }
}

/// How long `serve`'s stop may take once a task it cannot go on without
/// ended early (#385): at this deadline the process ends with exit 1. The
/// tests hold the end to 2 s, 1 s of room (#488).
const EARLY_END_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);

/// Ends the process with exit 1 at [`EARLY_END_DEADLINE`], from a plain
/// thread, so a runtime that is stuck (a stop waiting on a task that is
/// gone, a server's grace, the pool's close) cannot hold it. If the stop
/// ends first, `serve` returns exit 1 itself. No destructor runs after
/// `exit`, so the servers' groups are killed first, as on the panic exit
/// (#385, criterion 4).
fn end_at_deadline() {
    let deadline = std::thread::Builder::new()
        .name("serve-deadline".to_owned())
        .spawn(|| {
            std::thread::sleep(EARLY_END_DEADLINE);
            callgate::kill_children();
            std::process::exit(1);
        });
    if deadline.is_err() {
        callgate::kill_children();
        std::process::exit(1);
    }
}

/// A signal that stops a command.
#[derive(Clone, Copy, Debug)]
enum Stop {
    /// Ctrl-C (SIGINT).
    Interrupt,
    /// SIGTERM.
    Terminate,
}

impl Stop {
    /// The exit status of a command it stopped: 128 and the signal's
    /// number, as a shell reports a process the signal ended.
    fn status(self) -> u8 {
        match self {
            Stop::Interrupt => 130,
            Stop::Terminate => 143,
        }
    }

    /// The signal, as a message names it.
    fn name(self) -> &'static str {
        match self {
            Stop::Interrupt => "Ctrl-C",
            Stop::Terminate => "SIGTERM",
        }
    }
}

/// Ctrl-C and SIGTERM, with their handlers registered when this is made
/// (CON-001, #485): `serve` makes it before it begins the load, so a signal
/// that comes from then on is waited for, not the default that ends the
/// process at once.
struct StopSignals {
    #[cfg(unix)]
    signals: Option<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)>,
}

impl StopSignals {
    fn install() -> StopSignals {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let signals = signal(SignalKind::interrupt())
                .and_then(|interrupt| Ok((interrupt, signal(SignalKind::terminate())?)))
                .ok();
            StopSignals { signals }
        }
        #[cfg(not(unix))]
        StopSignals {}
    }

    /// Resolves on Ctrl-C, or on SIGTERM where there is one.
    async fn wait(&mut self) -> Stop {
        #[cfg(unix)]
        if let Some((interrupt, terminate)) = self.signals.as_mut() {
            return tokio::select! {
                _ = interrupt.recv() => Stop::Interrupt,
                _ = terminate.recv() => Stop::Terminate,
            };
        }
        stop_signal().await
    }
}

/// Resolves on Ctrl-C, or on SIGTERM where there is one.
async fn stop_signal() -> Stop {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            return tokio::select! {
                _ = tokio::signal::ctrl_c() => Stop::Interrupt,
                _ = terminate.recv() => Stop::Terminate,
            };
        }
    }
    let _ = tokio::signal::ctrl_c().await;
    Stop::Interrupt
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
fn secrets(args: &ArgMatches, output: Output) -> ExitCode {
    let Some((command, sub)) = args.subcommand() else {
        unreachable!("clap requires a secrets subcommand");
    };
    let json = output.json;
    let name = sub.try_get_one::<String>("name").ok().flatten().cloned();
    let mut backend_name = None;
    match run_secrets(command, sub, args, output, &mut backend_name) {
        Ok(action) => {
            if let (Some(action), true) = (action, json) {
                outln!(
                    "{}",
                    serde_json::json!({ "backend": backend_name, "name": name, "action": action })
                );
            }
            ExitCode::SUCCESS
        }
        Err(failure) => {
            errln!(
                "callgate secrets {command}: {}: {}",
                output.label("error"),
                failure.message
            );
            if let Some(hint) = failure.hint {
                errln!("  {}: {hint}", output.label("hint"));
            }
            if json {
                let mut document = serde_json::json!({
                    "backend": backend_name,
                    "error": { "code": failure.code, "message": failure.message },
                });
                if command != "list" {
                    document["name"] = serde_json::json!(name);
                }
                outln!("{document}");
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
    output: Output,
    backend_name: &mut Option<&'static str>,
) -> Result<Option<&'static str>, SecretsFailure> {
    if command == "set" && sub.get_many::<String>("value").is_some() {
        return Err(SecretsFailure {
            hint: Some("pipe it in: `printf '%s' \"$VALUE\" | callgate secrets set <NAME>`"),
            ..SecretsFailure::new(
                codes::VALUE_ON_COMMAND_LINE,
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
    let settings = secrets_settings(
        args.get_one::<PathBuf>("config").map(PathBuf::as_path),
        output,
    )
    .ok_or_else(|| {
        SecretsFailure::new(
            codes::CONFIG_INVALID,
            "the config is not valid (see above)",
            1,
        )
    })?;
    let backend = callgate::secrets::open(&settings)?;
    *backend_name = Some(backend.store().backend());
    match (command, name) {
        ("list", _) => {
            print_secrets(&backend, output)?;
            Ok(None)
        }
        ("set", Some(name)) => {
            let value = read_secret_value(&name)?;
            // Held while the command runs, so a panic's message is redacted
            // of it (#43).
            callgate::secrets::hold_secret(&name, &value);
            callgate::secrets::test_panic("after_secret_read", value.expose_secret());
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
fn secrets_settings(flag: Option<&Path>, output: Output) -> Option<SecretsSettings> {
    let Ok((path, _)) = config::discover(flag) else {
        return Some(config::secrets_settings(b""));
    };
    let name = path.display().to_string();
    let bytes = match config::read_config(&path) {
        Ok(bytes) => bytes,
        Err(err) => {
            errln!(
                "{name}: {}: cannot read the file: {err}",
                output.label("error")
            );
            return None;
        }
    };
    match config::check(&path, &bytes) {
        Ok(_) => Some(config::secrets_settings(&bytes)),
        Err(diagnostics) => {
            err!("{}", render_all(&name, &diagnostics, output));
            None
        }
    }
}

/// The secrets of `backend`, by name (or variable, for `env`), never values.
/// With `--quiet` (and no `--json`), nothing is printed.
fn print_secrets(backend: &Backend, output: Output) -> Result<(), SecretsFailure> {
    let (kind, entries): (&str, Vec<String>) = match backend {
        Backend::Keychain(keychain) => (
            "name",
            keychain.names()?.iter().map(ToString::to_string).collect(),
        ),
        Backend::Env(env) => ("variable", env.variables().map(str::to_owned).collect()),
        Backend::File(file) => ("name", file.names().map(ToString::to_string).collect()),
    };
    let backend_name = backend.store().backend();
    if output.json {
        let secrets: Vec<serde_json::Value> = entries
            .iter()
            .map(|entry| serde_json::json!({ kind: entry }))
            .collect();
        outln!(
            "{}",
            serde_json::json!({ "backend": backend_name, "secrets": secrets })
        );
    } else if !output.quiet {
        for entry in &entries {
            outln!("{entry}\t{backend_name}");
        }
    }
    Ok(())
}

/// The value for `name`: asked for without echo when stdin is a terminal,
/// otherwise read from stdin without its final newline. An empty value is
/// refused.
fn read_secret_value(name: &SecretName) -> Result<SecretString, SecretsFailure> {
    let unreadable = |message: String| SecretsFailure::new(codes::UNREADABLE_VALUE, message, 1);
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
            codes::UNREADABLE_VALUE,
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
            codes::EMPTY_VALUE,
            format!("the value for `{name}` is empty"),
            1,
        ));
    }
    Ok(value)
}

/// Runs a store operation to completion on a small runtime.
fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    runtime::current_thread_without_drivers()
        .expect("a current-thread runtime starts")
        .block_on(future)
}

/// The first [`MAX_SHOWN`] problems, then how many more there are.
fn render_all(name: &str, diagnostics: &[Diagnostic], output: Output) -> String {
    let mut out: String = diagnostics
        .iter()
        .take(MAX_SHOWN)
        .map(|d| render(name, d, "error", output))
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
/// A diagnostic for the terminal. Its message and hint quote the file's own
/// keys and values, and the file's name is the user's, so all three are
/// escaped (#133).
fn render(name: &str, diagnostic: &Diagnostic, severity: &str, output: Output) -> String {
    let included = diagnostic.file.as_ref().map(|f| f.display().to_string());
    let name = escape::text(included.as_deref().unwrap_or(name));
    let severity = output.label(severity);
    let message = escape::text(&diagnostic.message);
    let mut out = match diagnostic.position {
        Some(at) => format!("{name}:{}:{}: {severity}: {message}\n", at.line, at.column),
        None => format!("{name}: {severity}: {message}\n"),
    };
    if let Some(hint) = &diagnostic.hint {
        let _ = writeln!(out, "  {}: {}", output.label("hint"), escape::text(hint));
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

    /// #177: cli.md's heading for each command (`## \`callgate <command> …\``,
    /// or `###` for a subcommand) names exactly the long flags the command
    /// takes, its parent's included (`runs --store`, `tools --config`), and
    /// no other. The global `--json`, `--quiet` and `--color` are left out of
    /// the comparison, and so are hidden arguments.
    #[test]
    fn dx_001_cli_md_headings_name_every_flag() {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/cli.md"),
        )
        .expect("cli.md");
        let global = ["json", "quiet", "color", "help", "version"];
        let longs = |command: &Command| -> Vec<String> {
            command
                .get_arguments()
                .filter(|arg| !arg.is_hide_set())
                .filter_map(|arg| arg.get_long())
                .filter(|long| !global.contains(long))
                .map(str::to_owned)
                .collect()
        };
        // Each leaf command, with the flags its parent passes down.
        let mut leaves: Vec<(String, Vec<String>)> = Vec::new();
        for command in cli().get_subcommands() {
            let name = command.get_name().to_owned();
            if command.has_subcommands() {
                for sub in command.get_subcommands() {
                    let mut flags = longs(command);
                    flags.extend(longs(sub));
                    leaves.push((format!("{name} {}", sub.get_name()), flags));
                }
            } else {
                leaves.push((name, longs(command)));
            }
        }
        let mut wrong = Vec::new();
        for (path, flags) in leaves {
            let prefix = format!("`callgate {path}");
            let Some(heading) = text.lines().find(|line| {
                (line.starts_with("## ") || line.starts_with("### "))
                    && line.split_once(' ').is_some_and(|(_, rest)| {
                        rest.strip_prefix(&prefix)
                            .is_some_and(|after| after.starts_with([' ', '`']))
                    })
            }) else {
                wrong.push(format!("`callgate {path}` has no heading"));
                continue;
            };
            for flag in &flags {
                if !heading.contains(&format!("--{flag}")) {
                    wrong.push(format!("`callgate {path}`: the heading lacks `--{flag}`"));
                }
            }
            let named = heading
                .split("--")
                .skip(1)
                .filter_map(|rest| {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                        .collect();
                    (!name.is_empty()).then_some(name)
                })
                .filter(|name| !global.contains(&name.as_str()));
            for name in named {
                if !flags.contains(&name) {
                    wrong.push(format!(
                        "`callgate {path}`: the heading names `--{name}`, which it does not take"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    const PLAIN: Output = Output {
        json: false,
        quiet: false,
        color: false,
    };

    /// #133: a diagnostic quotes the config's own text, which may hold
    /// control or invisible characters; the terminal gets them escaped.
    #[test]
    fn dx_001_diagnostics_are_escaped_for_the_terminal() {
        let diagnostic = Diagnostic {
            file: None,
            position: Some(Position { line: 3, column: 1 }),
            message: "unknown key `a\u{1b}[2J\u{202e}b` in [server.x]".into(),
            hint: Some("did you mean `\u{200b}args`?".into()),
        };
        let shown = render("callgate\u{7}.toml", &diagnostic, "error", PLAIN);
        assert_eq!(
            shown,
            "callgate\\u{7}.toml:3:1: error: unknown key `a\\u{1b}[2J\\u{202e}b` in [server.x]\n  \
             hint: did you mean `\\u{200b}args`?\n"
        );
    }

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
        let text = render_all("c.toml", &diagnostics(53), PLAIN);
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
        let text = render_all("c.toml", &diagnostics(50), PLAIN);
        assert_eq!(text.lines().count(), 50);
        assert!(!text.contains("more"), "{text}");
    }
}
