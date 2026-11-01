//! The callgate command-line tool.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callgate::config::{self, Diagnostic, MAX_CONFIG_BYTES};
use clap::{Arg, Command, value_parser};

/// The file `callgate check` reads when no FILE is given.
const DEFAULT_CONFIG: &str = "callgate.toml";

/// At most this many problems are printed; the rest are counted.
const MAX_SHOWN: usize = 50;

const CHECK_EXIT_STATUS: &str = "\
Exit status:
  0  the file is a valid config
  1  the file is not a valid config, or cannot be read
  2  usage error";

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
}

fn main() -> ExitCode {
    let matches = cli().get_matches();
    match matches.subcommand() {
        Some(("check", args)) => match args.get_one::<PathBuf>("file") {
            Some(file) => check(file, false),
            None => check(Path::new(DEFAULT_CONFIG), true),
        },
        _ => unreachable!("clap requires a known subcommand"),
    }
}

/// `callgate check [FILE]`: exit 0 when valid, 1 when not (or unreadable).
fn check(path: &Path, default: bool) -> ExitCode {
    let name = path.display().to_string();
    let bytes = match read_bounded(path) {
        Ok(bytes) => bytes,
        Err(err) if default && err.kind() == io::ErrorKind::NotFound => {
            eprintln!("{name}: error: there is no {DEFAULT_CONFIG} in the current directory");
            eprintln!("  hint: run `callgate check <FILE>` to check a config elsewhere");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("{name}: error: cannot read the file: {err}");
            return ExitCode::FAILURE;
        }
    };
    match config::check(&bytes) {
        Ok(summary) => {
            println!(
                "{name}: ok ({}, {})",
                plural(summary.servers, "server"),
                plural(summary.rules, "rule")
            );
            ExitCode::SUCCESS
        }
        Err(diagnostics) => {
            eprint!("{}", render_all(&name, &diagnostics));
            ExitCode::FAILURE
        }
    }
}

/// Reads at most one byte more than the size limit, so an endless or huge
/// input (for example `/dev/zero`) is refused without reading it whole.
fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let limit = u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX) + 1;
    let mut bytes = Vec::new();
    File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The first [`MAX_SHOWN`] problems, then how many more there are.
fn render_all(name: &str, diagnostics: &[Diagnostic]) -> String {
    let mut out: String = diagnostics
        .iter()
        .take(MAX_SHOWN)
        .map(|d| render(name, d))
        .collect();
    if diagnostics.len() > MAX_SHOWN {
        let more = diagnostics.len() - MAX_SHOWN;
        let noun = if more == 1 { "error" } else { "errors" };
        let _ = writeln!(out, "{name}: and {more} more {noun}");
    }
    out
}

/// `<file>:<line>:<column>: error: <message>`, then the hint on its own line.
fn render(name: &str, diagnostic: &Diagnostic) -> String {
    let mut out = match diagnostic.position {
        Some(at) => format!(
            "{name}:{}:{}: error: {}\n",
            at.line, at.column, diagnostic.message
        ),
        None => format!("{name}: error: {}\n", diagnostic.message),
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
