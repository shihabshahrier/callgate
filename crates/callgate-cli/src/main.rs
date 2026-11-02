//! The callgate command-line tool.

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callgate::config::{self, Diagnostic, SecretsSettings};
use callgate::secrets::{Backend, SecretName, SecretStore, SecretString};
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

fn main() -> ExitCode {
    let matches = cli().get_matches();
    let output = Output::from(&matches);
    match matches.subcommand() {
        Some(("check", args)) => match args.get_one::<PathBuf>("file") {
            Some(file) => check(file, false, output),
            None => check(Path::new(DEFAULT_CONFIG), true, output),
        },
        Some(("secrets", args)) => secrets(args, output),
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
        if !self.color {
            return label.to_owned();
        }
        let code = match label {
            "error" => "1;31",
            "warning" => "1;33",
            _ => "1;36",
        };
        format!("\x1b[{code}m{label}\x1b[0m")
    }
}

/// `callgate check [FILE]`: exit 0 when valid, 1 when not (or unreadable).
/// With `--json`, stdout gets one document (docs/reference/cli.md):
/// `{"file", "valid", "servers", "rules", "errors", "warnings"}`.
fn check(path: &Path, default: bool, output: Output) -> ExitCode {
    let name = path.display().to_string();
    let unreadable = |message: String, hint: Option<String>| {
        let diagnostic = Diagnostic {
            file: None,
            position: None,
            message,
            hint,
        };
        eprint!("{}", render(&name, &diagnostic, "error", output));
        if output.json {
            print_check_json(&name, None, &[diagnostic], &[]);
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
            for warning in &summary.warnings {
                eprint!("{}", render(&name, warning, "warning", output));
            }
            if output.json {
                print_check_json(&name, Some(&summary), &[], &summary.warnings);
            } else if !output.quiet {
                println!(
                    "{name}: ok ({}, {})",
                    plural(summary.servers, "server"),
                    plural(summary.rules, "rule")
                );
            }
            ExitCode::SUCCESS
        }
        Err(diagnostics) => {
            eprint!("{}", render_all(&name, &diagnostics, output));
            if output.json {
                print_check_json(&name, None, &diagnostics, &[]);
            }
            ExitCode::FAILURE
        }
    }
}

/// `check`'s one JSON document: every problem, not only the first
/// [`MAX_SHOWN`], with its file, line, column, message and hint.
fn print_check_json(
    name: &str,
    summary: Option<&config::Summary>,
    errors: &[Diagnostic],
    warnings: &[Diagnostic],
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
    println!(
        "{}",
        serde_json::json!({
            "file": name,
            "valid": summary.is_some(),
            "servers": summary.map(|s| s.servers),
            "rules": summary.map(|s| s.rules),
            "errors": errors.iter().map(problem).collect::<Vec<_>>(),
            "warnings": warnings.iter().map(problem).collect::<Vec<_>>(),
        })
    );
}

/// `callgate secrets set|list|rm`.
fn secrets(args: &ArgMatches, output: Output) -> ExitCode {
    let error_label = output.label("error");
    let Some((command, sub)) = args.subcommand() else {
        unreachable!("clap requires a secrets subcommand");
    };
    if command == "set" && sub.get_many::<String>("value").is_some() {
        eprintln!(
            "callgate secrets set: {error_label}: a secret's value is read from stdin, never from the \
             command line, where shell history and other users can see it"
        );
        eprintln!("  hint: pipe it in: `printf '%s' \"$VALUE\" | callgate secrets set <NAME>`");
        return ExitCode::from(2);
    }
    let name = match sub.try_get_one::<String>("name").ok().flatten() {
        Some(text) => match SecretName::parse(text) {
            Ok(name) => Some(name),
            Err(error) => {
                eprintln!(
                    "callgate secrets {command}: {}: {error}",
                    output.label("error")
                );
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let Some(settings) = secrets_settings(
        args.get_one::<PathBuf>("config").map(PathBuf::as_path),
        output,
    ) else {
        return ExitCode::FAILURE;
    };
    let backend = match callgate::secrets::open(&settings) {
        Ok(backend) => backend,
        Err(error) => {
            eprintln!(
                "callgate secrets {command}: {}: {error}",
                output.label("error")
            );
            return ExitCode::FAILURE;
        }
    };
    let result = match (command, name) {
        ("list", _) => {
            print_secrets(&backend, output);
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
            eprintln!(
                "callgate secrets {command}: {}: {error}",
                output.label("error")
            );
            ExitCode::FAILURE
        }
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
            eprintln!(
                "{name}: {}: cannot read the file: {err}",
                output.label("error")
            );
            return None;
        }
    };
    match config::check(&path, &bytes) {
        Ok(_) => Some(config::secrets_settings(&bytes)),
        Err(diagnostics) => {
            eprint!("{}", render_all(&name, &diagnostics, output));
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
/// With `--quiet` (and no `--json`), nothing is printed.
fn print_secrets(backend: &Backend, output: Output) {
    let (kind, entries): (&str, Vec<String>) = match backend {
        Backend::Env(env) => ("variable", env.variables().map(str::to_owned).collect()),
        Backend::File(file) => ("name", file.names().map(ToString::to_string).collect()),
    };
    let backend_name = store(backend).backend();
    if output.json {
        let secrets: Vec<serde_json::Value> = entries
            .iter()
            .map(|entry| serde_json::json!({ kind: entry }))
            .collect();
        println!(
            "{}",
            serde_json::json!({ "backend": backend_name, "secrets": secrets })
        );
    } else if !output.quiet {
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
fn render(name: &str, diagnostic: &Diagnostic, severity: &str, output: Output) -> String {
    let included = diagnostic.file.as_ref().map(|f| f.display().to_string());
    let name = included.as_deref().unwrap_or(name);
    let severity = output.label(severity);
    let mut out = match diagnostic.position {
        Some(at) => format!(
            "{name}:{}:{}: {severity}: {}\n",
            at.line, at.column, diagnostic.message
        ),
        None => format!("{name}: {severity}: {}\n", diagnostic.message),
    };
    if let Some(hint) = &diagnostic.hint {
        let _ = writeln!(out, "  {}: {hint}", output.label("hint"));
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

    const PLAIN: Output = Output {
        json: false,
        quiet: false,
        color: false,
    };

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

    #[test]
    fn dx_001_check_shows_50_errors_without_a_count() {
        let text = render_all("c.toml", &diagnostics(50), PLAIN);
        assert_eq!(text.lines().count(), 50);
        assert!(!text.contains("more"), "{text}");
    }
}
