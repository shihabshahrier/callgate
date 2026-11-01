//! The callgate command-line tool.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callgate::config::{self, Diagnostic, MAX_CONFIG_BYTES};
use clap::{Arg, Command, value_parser};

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
                        .help("The config file to check")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                )
                .after_help(CHECK_EXIT_STATUS),
        )
}

fn main() -> ExitCode {
    let matches = cli().get_matches();
    match matches.subcommand() {
        Some(("check", args)) => check(args.get_one::<PathBuf>("file").expect("FILE is required")),
        _ => unreachable!("clap requires a known subcommand"),
    }
}

/// `callgate check <file>`: exit 0 when valid, 1 when not (or unreadable).
fn check(path: &Path) -> ExitCode {
    let name = path.display().to_string();
    let bytes = match read_bounded(path) {
        Ok(bytes) => bytes,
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
            for diagnostic in &diagnostics {
                eprint!("{}", render(&name, diagnostic));
            }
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
