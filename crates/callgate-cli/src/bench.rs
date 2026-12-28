//! `callgate bench run | report` (DX-001, #40): starts the benchmark
//! harness's own `bench run` or `bench report` (`bench/`, the project
//! `callgate-bench`) with uv, in the harness's locked environment, against
//! the callgate that was run. It adds nothing to what they do: the
//! arguments, the streams, the environment, the signals and the exit status
//! are the harness's (the architect's criteria, 8109421157 and 8158545381).

use std::ffi::{OsStr, OsString};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Arg, ArgMatches, Command, value_parser};
use serde_json::json;

use crate::{Output, codes, escape};

/// The variable that names the harness's directory.
const HARNESS_VARIABLE: &str = "CALLGATE_BENCH";

/// The variable the harness reads the binary under test from.
const BINARY_VARIABLE: &str = "CALLGATE_BIN";

/// The harness's project, as its `pyproject.toml` names it.
const PROJECT: &str = "callgate-bench";

/// The most that is read of a `pyproject.toml`.
const MAX_PROJECT_BYTES: u64 = 1024 * 1024;

const HELP: &str = "\
The harness is in callgate's repository (bench/), not in the installed package.
It is the first of --harness DIR, $CALLGATE_BENCH and the bench/ directory of the
nearest parent of the working directory. It runs with uv, in its locked
environment, and with CALLGATE_BIN set to this callgate unless it is set already.

callgate's own flags come before `run` or `report`. What follows is the
harness's, --json included. `callgate bench run -- --help` is the harness's help.

Exit status:
  0 to 11  the harness's own (bench/README.md)
  1        also: no harness or no uv
  2        also: usage error";

/// `bench` as its help shows it and its usage errors are written.
pub(crate) fn command() -> Command {
    let harness_arguments = || {
        Arg::new("arguments")
            .value_name("HARNESS ARGUMENTS")
            .num_args(0..)
            .help("Passed to the harness unchanged, flags included")
    };
    let sub = |name: &'static str, about: &'static str| {
        Command::new(name)
            .about(about)
            .override_usage(format!(
                "callgate bench [OPTIONS] {name} [HARNESS ARGUMENTS]..."
            ))
            .arg(harness_arguments())
            .after_help(HELP)
    };
    group()
        .arg_required_else_help(true)
        .subcommand(sub("run", "Run a benchmark round with the harness"))
        .subcommand(sub(
            "report",
            "Report on a round's results with the harness",
        ))
}

/// `bench` with its own flags and no subcommand of its own.
fn group() -> Command {
    Command::new("bench")
        .about("Run the benchmark harness in callgate's repository against this callgate")
        .subcommand_required(true)
        .arg(
            Arg::new("harness")
                .long("harness")
                .value_name("DIR")
                .value_parser(value_parser!(PathBuf))
                .global(true)
                .help("The harness's directory [default: see below]"),
        )
        .after_help(HELP)
}

/// The command line `argv` as a start of the harness, when it is one:
/// `bench run` or `bench report`, and not that command's own help. The rest
/// is `cli`'s, which has [`command`].
///
/// The arguments after `run` or `report` are read as no flag of callgate's,
/// so here they are an external subcommand's to clap, which gives them back
/// as they were.
pub(crate) fn passed_on(cli: Command, argv: &[OsString]) -> Option<ArgMatches> {
    if !argv.iter().any(|argument| argument == "bench") {
        return None;
    }
    let matches = cli
        .mut_subcommand("bench", |_| {
            group()
                .allow_external_subcommands(true)
                .external_subcommand_value_parser(value_parser!(OsString))
        })
        .try_get_matches_from(argv)
        .ok()?;
    let ("run" | "report", passed) = matches.subcommand_matches("bench")?.subcommand()? else {
        return None;
    };
    // Only a first `--help` is callgate's: a later one is the harness's
    // (8111813333).
    let own_help = given(passed)
        .first()
        .is_some_and(|first| *first == "--help" || *first == "-h");
    (!own_help).then_some(matches)
}

/// The arguments after `run` or `report`, as given.
fn given(passed: &ArgMatches) -> Vec<&OsString> {
    passed
        .get_many::<OsString>("")
        .map(Iterator::collect)
        .unwrap_or_default()
}

/// Why the harness did not start.
struct Failure {
    code: &'static str,
    message: String,
}

impl Failure {
    fn io(message: String) -> Self {
        Self {
            code: codes::IO_ERROR,
            message,
        }
    }
}

/// `callgate bench run | report`, for the matches [`passed_on`] gave.
pub(crate) fn run(args: &ArgMatches, output: Output) -> ExitCode {
    let Some((name, passed)) = args.subcommand() else {
        unreachable!("passed_on gives a command line with `run` or `report`");
    };
    let mut arguments = given(passed);
    // A first `--` ends callgate's arguments and is not the harness's.
    if arguments.first().is_some_and(|first| *first == "--") {
        arguments.remove(0);
    }
    let flag = args.get_one::<PathBuf>("harness").map(PathBuf::as_path);
    let started = harness(flag, std::env::var_os(HARNESS_VARIABLE).as_deref())
        .and_then(|harness| start(&harness, name, &arguments));
    let failure = match started {
        Ok(code) => return code,
        Err(failure) => failure,
    };
    errln!(
        "callgate bench {name}: {}: {}",
        output.label("error"),
        escape::line(&failure.message)
    );
    if output.json {
        let document = json!({"error": {"code": failure.code, "message": failure.message}});
        outln!("{}", escape::json(&document.to_string()));
    }
    ExitCode::FAILURE
}

/// The harness's directory: `flag`, else `variable` unless it is empty, else
/// `bench/` under the nearest parent of the working directory. One the
/// caller named is used or refused, never passed over for the next.
fn harness(flag: Option<&Path>, variable: Option<&OsStr>) -> Result<PathBuf, Failure> {
    let not_found = |message: String| Failure {
        code: codes::HARNESS_NOT_FOUND,
        message,
    };
    let variable = variable.filter(|value| !value.is_empty()).map(Path::new);
    let named = flag
        .map(|dir| (dir, "--harness"))
        .or(variable.map(|dir| (dir, HARNESS_VARIABLE)));
    if let Some((dir, by)) = named {
        if !is_harness(dir) {
            return Err(not_found(format!(
                "{}, which {by} names, is not the benchmark harness: it has no pyproject.toml of \
                 the project `{PROJECT}`. The harness is `bench/` in callgate's repository, not in \
                 the installed package",
                dir.display()
            )));
        }
        // Absolute, so uv does not read a name such as `-x` as a flag.
        return std::path::absolute(dir)
            .map_err(|error| Failure::io(format!("cannot resolve {}: {error}", dir.display())));
    }
    let cwd = std::env::current_dir()
        .map_err(|error| Failure::io(format!("cannot read the working directory: {error}")))?;
    cwd.ancestors()
        .map(|parent| parent.join("bench"))
        .find(|dir| is_harness(dir))
        .ok_or_else(|| {
            not_found(format!(
                "no benchmark harness here: it is `bench/` in callgate's repository, not in the \
                 installed package. Run this in a checkout, or name the directory with --harness \
                 <DIR> or {HARNESS_VARIABLE}"
            ))
        })
}

/// Whether `dir` holds the harness: a `pyproject.toml` that names it.
fn is_harness(dir: &Path) -> bool {
    let mut text = String::new();
    let read = std::fs::File::open(dir.join("pyproject.toml"))
        .and_then(|file| file.take(MAX_PROJECT_BYTES).read_to_string(&mut text));
    read.is_ok()
        && text
            .parse::<toml::Table>()
            .is_ok_and(|project| project_name(&project) == Some(PROJECT))
}

/// `[project] name` of a `pyproject.toml`.
fn project_name(project: &toml::Table) -> Option<&str> {
    project.get("project")?.get("name")?.as_str()
}

/// Starts `bench <name> <arguments>` of the harness in `dir`. Returns only
/// when it did not start (on Unix), or with its exit code.
fn start(dir: &Path, name: &str, arguments: &[&OsString]) -> Result<ExitCode, Failure> {
    let mut uv = std::process::Command::new("uv");
    uv.args(["run", "--project"])
        .arg(dir)
        .args(["--locked", "bench", name])
        .args(arguments);
    if std::env::var_os(BINARY_VARIABLE).is_none() {
        let callgate = std::env::current_exe()
            .map_err(|error| Failure::io(format!("cannot find this callgate's path: {error}")))?;
        uv.env(BINARY_VARIABLE, callgate);
    }
    become_it(uv).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => Failure {
            code: codes::UV_NOT_FOUND,
            message: "uv is not on PATH; the benchmark harness runs with it \
                      (https://docs.astral.sh/uv/)"
                .to_owned(),
        },
        _ => Failure::io(format!("cannot start uv: {error}")),
    })
}

/// Replaces this process with `uv`. So there is no second process to be left
/// behind: every signal, a closed stream and the exit status are the
/// harness's own (8158545381).
#[cfg(unix)]
fn become_it(mut uv: std::process::Command) -> std::io::Result<ExitCode> {
    use std::os::unix::process::CommandExt as _;

    Err(uv.exec())
}

/// There is no `exec` here: waits for `uv`. A console sends Ctrl-C to both.
#[cfg(not(unix))]
fn become_it(mut uv: std::process::Command) -> std::io::Result<ExitCode> {
    let code = uv.status()?.code();
    Ok(ExitCode::from(
        code.and_then(|code| u8::try_from(code).ok()).unwrap_or(1),
    ))
}
