//! `callgate tools list`, `tools search <query>` and `tools show <tool>`
//! (DX-001, #40): the tools `serve` offers, from the discovered config's
//! servers, started as `serve` starts them (their secrets loaded, so
//! redacted from everything shown). Descriptions and schemas come from the
//! servers and are untrusted: text views escape them, one line per field.
//!
//! `tools diff [<tool>]` and `tools accept <tool> | --all` (CON-004) review
//! and pin the quarantined tools that listings recorded, from the store and
//! `callgate.lock` alone: they start no server and resolve no secret.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use callgate::config;
use callgate::review::{Change, Review, ReviewError, Target};
use callgate::tools::{
    self, DEFAULT_SEARCH_LIMIT, Listed, MAX_QUERY_CHARS, MAX_SEARCH_LIMIT, ServerListing,
    ShowError, Shown, Tools,
};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use serde_json::{Value, json};

use crate::{Output, codes as code, escape};

/// Longest description a text view shows on a tool's line, in characters.
const MAX_LINE_DESCRIPTION_CHARS: usize = 100;

const TOOLS_HELP: &str = "\
The servers are the config's (found as for every command: --config FILE,
$CALLGATE_CONFIG, ./callgate.toml, then the user config directory). Each is
started as callgate serve starts it, with the secrets it refers to, and asked
for its tools; no tool is called. Tool names are server.tool. Descriptions
and schemas are the servers' own text, redacted and shown escaped.

Tools are pinned in callgate.lock, next to the config. A tool that is new, or
changed since it was pinned, is quarantined: not shown, and refused by serve.
Each listing records what changed in the journal's store; tools diff shows
it and tools accept pins it, starting no server.

Exit status:
  0    done
  1    the config or callgate.lock is not valid, a secret cannot be resolved,
       a server could not list its tools (list), there is no such tool, or it
       is quarantined (show), or accept refused the tool (see cli.md)
  2    usage error
  130  stopped by Ctrl-C (143: by SIGTERM); the servers it started were stopped";

/// `callgate tools`'s command line.
pub(crate) fn command() -> Command {
    Command::new("tools")
        .about("List, search and show the tools of the configured servers")
        .subcommand_required(true)
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("FILE")
                .value_parser(value_parser!(PathBuf))
                .global(true)
                .help("The config file whose servers to list [default: see below]"),
        )
        .after_help(TOOLS_HELP)
        .subcommand(
            Command::new("list")
                .about("List every tool, with its labels and calling mode")
                .after_help(TOOLS_HELP),
        )
        .subcommand(
            Command::new("search")
                .about("Search the tools, ranked as the search_tools meta-tool ranks them")
                .after_help(TOOLS_HELP)
                .arg(
                    Arg::new("query")
                        .value_name("QUERY")
                        .required(true)
                        .value_parser(parse_query)
                        .help("What the tool does, in a few words, or its name"),
                )
                .arg(
                    Arg::new("limit")
                        .long("limit")
                        .value_name("N")
                        .value_parser(value_parser!(u64).range(1..=MAX_SEARCH_LIMIT as u64))
                        // DEFAULT_SEARCH_LIMIT, checked by a unit test.
                        .default_value("10")
                        .help("At most N tools, the best"),
                ),
        )
        .subcommand(
            Command::new("show")
                .about("Show one tool: its stub, its schemas and its labels")
                .after_help(TOOLS_HELP)
                .arg(
                    Arg::new("tool")
                        .value_name("TOOL")
                        .required(true)
                        .help("The tool, as server.tool"),
                ),
        )
        .subcommand(
            Command::new("diff")
                .about("Show what changed in each quarantined tool, as it was last listed")
                .after_help(TOOLS_HELP)
                .arg(
                    Arg::new("tool")
                        .value_name("TOOL")
                        .help("Only this tool, as server.tool"),
                ),
        )
        .subcommand(
            Command::new("accept")
                .about("Pin a quarantined tool in callgate.lock, as tools diff shows it")
                .after_help(TOOLS_HELP)
                .arg(
                    Arg::new("tool")
                        .value_name("TOOL")
                        .required_unless_present("all")
                        .conflicts_with("all")
                        .help("The tool, as server.tool"),
                )
                .arg(
                    Arg::new("all")
                        .long("all")
                        .action(ArgAction::SetTrue)
                        .help("Every tool tools diff lists"),
                )
                .arg(
                    Arg::new("hash")
                        .long("hash")
                        .value_name("PIN")
                        .conflicts_with("all")
                        .help("Refuse unless the tool's pending pin is PIN, the one reviewed"),
                ),
        )
}

/// A query of at most [`MAX_QUERY_CHARS`] characters, as `search_tools`
/// takes.
fn parse_query(text: &str) -> Result<String, String> {
    if text.chars().count() > MAX_QUERY_CHARS {
        return Err(format!(
            "must be at most {MAX_QUERY_CHARS} characters; say what the tool does in a few words"
        ));
    }
    Ok(text.to_owned())
}

/// Why `tools` failed.
struct Failure {
    code: &'static str,
    message: String,
    /// What `--json` prints besides the error, when the command got that far.
    document: Option<Value>,
}

impl Failure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            document: None,
        }
    }
}

/// `callgate tools list|search|show`.
pub(crate) fn run(args: &ArgMatches, output: Output) -> ExitCode {
    let (name, sub) = args.subcommand().expect("clap requires a subcommand");
    let what = format!("callgate tools {name}");
    // It starts the servers: no env-backend secret stays in its exec-time
    // environment, where they could read it (#312).
    #[cfg(unix)]
    if let Err(message) = crate::reexec::without_env_secrets() {
        return fail(&what, &Failure::new(code::IO_ERROR, message), output);
    }
    let loaded = match load(args, output) {
        Ok(loaded) => loaded,
        Err(failure) => return fail(&what, &failure, output),
    };
    let runtime = match crate::runtime::multi_thread() {
        Ok(runtime) => runtime,
        Err(error) => {
            return fail(
                &what,
                &Failure::new(code::IO_ERROR, format!("cannot start a runtime: {error}")),
                output,
            );
        }
    };
    // Ctrl-C or SIGTERM stops the command (#138). The servers it started
    // are in process groups of their own, so the signal does not reach
    // them: every group is ended before it exits 130 (143 on SIGTERM).
    if matches!(name, "diff" | "accept") {
        // Both only read the journal: an old default one is read where it
        // is (ruling Q6 on #280, on #309).
        let mut loaded = loaded;
        if let Some(path) = &loaded.journal.path {
            match crate::runs::reading_path(path, output) {
                Ok(path) => loaded.journal.path = Some(path),
                Err(error) => return fail(&what, &Failure::new(code::IO_ERROR, error), output),
            }
        }
        let review = Review::new(&loaded);
        let done = runtime.block_on(async {
            if name == "diff" {
                diff(&review, sub, output).await
            } else {
                accept(&review, sub, output).await
            }
        });
        runtime.shutdown_background();
        return match done {
            Ok(()) => ExitCode::SUCCESS,
            Err(failure) => fail(&what, &failure, output),
        };
    }
    let ended = runtime.block_on(async {
        // One listener for all three stages: a listener made anew for each
        // could miss a signal sent between one stage's end and the next's
        // start, and the command would then neither stop nor exit.
        let stop = crate::stop_signal();
        tokio::pin!(stop);
        // Biased, the stop branch first: it is polled, so the signal handlers
        // are installed, before anything starts a server (#153 review).
        let tools = tokio::select! {
            biased;
            stop = &mut stop => return Ended::Stopped(stop),
            opened = open(loaded) => match opened {
                Ok(tools) => tools,
                Err(failure) => return Ended::Done((Printed::default(), Err(failure))),
            },
        };
        let done = tokio::select! {
            biased;
            stop = &mut stop => return Ended::Stopped(stop),
            done = subcommand(&tools, name, sub, &what, output) => done,
        };
        // The command's result is ready, and printed once the servers have
        // stopped (#161 review): a closed output then ends the command with
        // nothing left running. A signal while they stop ends them, and the
        // command with its status, with one document.
        tokio::select! {
            biased;
            stop = &mut stop => Ended::After(done, stop),
            () = tools.stop() => Ended::Done(done),
        }
    });
    match ended {
        Ended::Done((printed, done)) => {
            runtime.shutdown_background();
            printed.print();
            match done {
                Ok(()) => ExitCode::SUCCESS,
                Err(failure) => fail(&what, &failure, output),
            }
        }
        Ended::After((printed, done), stop) => {
            runtime.block_on(callgate::stop_all_servers());
            runtime.shutdown_background();
            printed.print();
            if let Err(failure) = done {
                fail(&what, &failure, output);
            }
            ExitCode::from(stop.status())
        }
        Ended::Stopped(stop) => {
            runtime.block_on(callgate::stop_all_servers());
            runtime.shutdown_background();
            let message = format!(
                "stopped by {}; the servers it started were stopped",
                stop.name()
            );
            if output.json {
                let document = json!({"error": {"code": code::INTERRUPTED, "message": message}});
                outln!("{}", escape::json(&document.to_string()));
            } else {
                errln!("{what}: {}: {message}", output.label("error"));
            }
            ExitCode::from(stop.status())
        }
    }
}

/// How `run`'s work ended.
enum Ended {
    /// The command ran, and its servers stopped.
    Done((Printed, Result<(), Failure>)),
    /// A signal stopped it before its result.
    Stopped(crate::Stop),
    /// A signal came while its servers stopped, after its result.
    After((Printed, Result<(), Failure>), crate::Stop),
}

/// What a subcommand prints, kept until its servers have stopped.
#[derive(Default)]
struct Printed {
    stdout: String,
    stderr: String,
}

impl Printed {
    fn print(&self) {
        if !self.stdout.is_empty() {
            out!("{}", self.stdout);
        }
        if !self.stderr.is_empty() {
            err!("{}", self.stderr);
        }
    }
}

/// `loaded`'s servers, ready to list.
async fn open(loaded: config::Loaded) -> Result<Tools, Failure> {
    Tools::open(loaded).await.map_err(|error| {
        let code = match error.code() {
            "store_newer" => code::STORE_NEWER,
            "store_busy" => code::STORE_BUSY,
            _ => code::CONFIG_INVALID,
        };
        Failure::new(code, error.to_string())
    })
}

/// The command `name`, on `tools`: what it prints, and how it ended.
async fn subcommand(
    tools: &Tools,
    name: &str,
    sub: &ArgMatches,
    what: &str,
    output: Output,
) -> (Printed, Result<(), Failure>) {
    let mut printed = Printed::default();
    let done = match name {
        "list" => list(tools, what, output, &mut printed).await,
        "search" => search(tools, sub, what, output, &mut printed).await,
        _ => show(tools, sub, output, &mut printed).await,
    };
    (printed, done)
}

/// Prints `failure` on stderr, and with `--json` as the one document's
/// `error`.
fn fail(what: &str, failure: &Failure, output: Output) -> ExitCode {
    errln!(
        "{what}: {}: {}",
        output.label("error"),
        escape::line(&failure.message)
    );
    if output.json {
        let mut document = failure.document.clone().unwrap_or_else(|| json!({}));
        document["error"] = json!({"code": failure.code, "message": failure.message});
        outln!("{}", escape::json(&document.to_string()));
    }
    ExitCode::FAILURE
}

/// The discovered config, loaded.
fn load(args: &ArgMatches, output: Output) -> Result<config::Loaded, Failure> {
    let flag = args.get_one::<PathBuf>("config").map(PathBuf::as_path);
    let path = match config::discover(flag) {
        Ok((path, _)) => path,
        Err(looked) => {
            let looked: Vec<String> = looked.iter().map(|p| p.display().to_string()).collect();
            return Err(Failure::new(
                code::IO_ERROR,
                format!(
                    "no config found (looked for {}); pass --config <FILE>, or set \
                     CALLGATE_CONFIG",
                    looked.join(" and ")
                ),
            ));
        }
    };
    let name = path.display().to_string();
    let bytes = config::read_config(&path)
        .map_err(|error| Failure::new(code::IO_ERROR, format!("cannot read {name}: {error}")))?;
    config::load(&path, &bytes).map_err(|diagnostics| {
        err!("{}", crate::render_all(&name, &diagnostics, output));
        Failure::new(
            code::CONFIG_INVALID,
            format!("{name} is not a valid config; `callgate check {name}` says why"),
        )
    })
}

/// `tool`'s fields every view shares, for `--json`.
fn tool_json(tool: &Listed) -> Value {
    let conditional: Vec<Value> = tool
        .conditional_labels
        .iter()
        .map(|entry| json!({"labels": entry.labels, "when": entry.when}))
        .collect();
    let mut listed = json!({
        "name": tool.name,
        "server": tool.server,
        "description": tool.description,
        "labels": tool.labels,
        "conditional_labels": conditional,
        "labels_in_effect": tools::LABELS_IN_EFFECT,
        "calling_mode": tool.calling_mode,
    });
    // Only for a refused tool (#334), so a listing within the bounds reads
    // as before.
    if let Some(refused) = &tool.schema_refused {
        listed["schema_refused"] = json!(refused);
    }
    listed
}

async fn list(
    tools: &Tools,
    what: &str,
    output: Output,
    printed: &mut Printed,
) -> Result<(), Failure> {
    let (servers, listed) = tools.list().await;
    let document = output.json.then(|| {
        let all: Vec<Value> = listed.iter().map(tool_json).collect();
        json!({"tools": all, "servers": servers_json(&servers)})
    });
    if !output.json && !output.quiet {
        printed.stdout.push_str(&list_text(&listed));
    }
    finish(document, &servers, what, output, printed)
}

/// Each server's listing, for `--json`.
fn servers_json(servers: &[ServerListing]) -> Vec<Value> {
    servers
        .iter()
        .map(|server| match &server.tools {
            Ok(count) => json!({"name": server.name, "status": "ok", "tools": count}),
            // CON-006: excluded by `[servers]`, not a failure.
            Err(error) if error.code == tools::NOT_ALLOWED => {
                json!({"name": server.name, "status": "excluded", "reason": error.message})
            }
            Err(error) => json!({"name": server.name, "status": "fail", "error": error.message}),
        })
        .collect()
}

/// Prints `document`, when there is one, if every server listed its
/// tools. Otherwise each failing server is named on stderr, and the command
/// fails with `listing_failed` (`listing_too_large` when every failing
/// server went over a listing limit, #162), `document` carrying the error:
/// the other servers' tools were shown all the same.
fn finish(
    document: Option<Value>,
    servers: &[ServerListing],
    what: &str,
    output: Output,
    printed: &mut Printed,
) -> Result<(), Failure> {
    for server in servers {
        if let Err(error) = &server.tools
            && error.code == tools::NOT_ALLOWED
        {
            let _ = writeln!(
                printed.stderr,
                "{what}: {}: {}; its tools are left out (not_allowed)",
                output.label("note"),
                escape::line(&error.message)
            );
        }
    }
    let failed: Vec<(&str, &str)> = servers
        .iter()
        .filter_map(|server| match &server.tools {
            Ok(_) => None,
            Err(error) if error.code == tools::NOT_ALLOWED => None,
            Err(error) => Some((server.name.as_str(), error.message.as_str())),
        })
        .collect();
    let too_large = servers.iter().all(|server| match &server.tools {
        Ok(_) => true,
        Err(error) => error.code == code::LISTING_TOO_LARGE || error.code == tools::NOT_ALLOWED,
    });
    if failed.is_empty() {
        if let Some(document) = document {
            let _ = writeln!(printed.stdout, "{}", escape::json(&document.to_string()));
        }
        return Ok(());
    }
    for (name, error) in &failed {
        let _ = writeln!(
            printed.stderr,
            "{what}: {}: server `{name}` could not list its tools: {}",
            output.label("error"),
            escape::line(error)
        );
    }
    let names: Vec<String> = failed.iter().map(|(name, _)| format!("`{name}`")).collect();
    let message = match failed.len() {
        1 => format!("1 server could not list its tools: {}", names[0]),
        n => format!(
            "{n} servers could not list their tools: {}",
            names.join(", ")
        ),
    };
    let failure = if too_large {
        code::LISTING_TOO_LARGE
    } else {
        code::LISTING_FAILED
    };
    Err(Failure {
        document,
        ..Failure::new(failure, message)
    })
}

/// One aligned line per tool: its name, labels, calling mode and the start
/// of its description, each escaped onto the line.
fn list_text(listed: &[Listed]) -> String {
    if listed.is_empty() {
        return "no tools\n".to_owned();
    }
    let rows: Vec<[String; 4]> = listed
        .iter()
        .map(|tool| {
            [
                escape::line(&tool.name),
                labels_text(tool),
                if tool.schema_refused.is_some() {
                    "refused".to_owned()
                } else {
                    tool.calling_mode.to_owned()
                },
                one_line(&tool.description),
            ]
        })
        .collect();
    let mut text = table(&["TOOL", "LABELS", "MODE", "DESCRIPTION"], &rows);
    // Why each refused tool is (#334), under the table.
    for tool in listed {
        if let Some(refused) = &tool.schema_refused {
            let _ = writeln!(
                text,
                "{}: {}",
                escape::line(&tool.name),
                escape::line(refused)
            );
        }
    }
    text
}

/// `rows` under `header`, each column as wide as its widest cell but the
/// last.
fn table<const N: usize>(header: &[&str; N], rows: &[[String; N]]) -> String {
    let mut widths = header.map(|cell| cell.chars().count());
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    let mut push = |cells: Vec<&str>| {
        let mut line = String::new();
        for (n, cell) in cells.iter().enumerate() {
            if n + 1 == N {
                line.push_str(cell);
            } else {
                let _ = write!(line, "{cell:<width$}  ", width = widths[n]);
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    };
    push(header.to_vec());
    for row in rows {
        push(row.iter().map(String::as_str).collect());
    }
    out
}

/// `tool`'s labels for a text view, on one line: those of every call
/// (`-` for none), then each conditional entry's as `label (when …)`.
fn labels_text(tool: &Listed) -> String {
    let mut parts = Vec::new();
    if tool.labels.is_empty() {
        parts.push("-".to_owned());
    } else {
        parts.push(tool.labels.join(","));
    }
    for entry in &tool.conditional_labels {
        parts.push(format!("{} (when {})", entry.labels.join(","), entry.when));
    }
    escape::line(&parts.join("; "))
}

/// The start of `description` on one line: at most
/// [`MAX_LINE_DESCRIPTION_CHARS`] characters of it, escaped.
fn one_line(description: &str) -> String {
    let mut kept: String = description
        .chars()
        .take(MAX_LINE_DESCRIPTION_CHARS)
        .collect();
    if description.chars().count() > MAX_LINE_DESCRIPTION_CHARS {
        kept.push('…');
    }
    escape::line(&kept)
}

async fn search(
    tools: &Tools,
    args: &ArgMatches,
    what: &str,
    output: Output,
    printed: &mut Printed,
) -> Result<(), Failure> {
    let query = args.get_one::<String>("query").map_or("", String::as_str);
    let limit = args
        .get_one::<u64>("limit")
        .and_then(|n| usize::try_from(*n).ok())
        .unwrap_or(DEFAULT_SEARCH_LIMIT);
    let (servers, found) = tools.search(query, limit).await;
    let document = output.json.then(|| {
        let all: Vec<Value> = found.iter().map(tool_json).collect();
        json!({"query": query, "tools": all, "servers": servers_json(&servers)})
    });
    if !output.json && !output.quiet {
        if found.is_empty() {
            let _ = writeln!(
                printed.stdout,
                "no tool matches {}",
                escape::line(&format!("{query:?}"))
            );
        } else {
            let rows: Vec<[String; 2]> = found
                .iter()
                .map(|tool| [escape::line(&tool.name), one_line(&tool.description)])
                .collect();
            printed
                .stdout
                .push_str(&table(&["TOOL", "DESCRIPTION"], &rows));
        }
    }
    finish(document, &servers, what, output, printed)
}

async fn show(
    tools: &Tools,
    args: &ArgMatches,
    output: Output,
    printed: &mut Printed,
) -> Result<(), Failure> {
    let name = args.get_one::<String>("tool").map_or("", String::as_str);
    let shown = tools.show(name).await.map_err(|error| match error {
        ShowError::NoSuchTool(message) => Failure::new(code::NO_SUCH_TOOL, message),
        ShowError::Unavailable(message) => Failure::new(code::LISTING_FAILED, message),
        ShowError::TooLarge(message) => Failure::new(code::LISTING_TOO_LARGE, message),
        ShowError::NotAllowed(message) => Failure::new(code::NOT_ALLOWED, message),
        ShowError::Quarantined(message) => Failure::new(code::QUARANTINED, message),
    })?;
    if output.json {
        let mut document = tool_json(&shown.listed);
        document["stub"] = json!(shown.stub);
        document["input_schema"] = shown.input_schema.clone();
        document["output_schema"] = shown.output_schema.clone().unwrap_or(Value::Null);
        let _ = writeln!(printed.stdout, "{}", escape::json(&document.to_string()));
    } else if !output.quiet {
        printed.stdout.push_str(&show_text(&shown));
    }
    Ok(())
}

/// A tool in full: its fields one per line, then its stub and its schemas.
fn show_text(shown: &Shown) -> String {
    let tool = &shown.listed;
    let mut out = String::new();
    let _ = writeln!(out, "tool:         {}", escape::line(&tool.name));
    let _ = writeln!(out, "server:       {}", escape::line(&tool.server));
    let _ = writeln!(out, "labels:       {}", labels_text(tool));
    let _ = writeln!(out, "calling mode: {}", tool.calling_mode);
    let _ = writeln!(out, "description:  {}", escape::line(&tool.description));
    let _ = writeln!(out, "\nstub:\n{}", escape::text(shown.stub.trim_end()));
    let _ = writeln!(out, "\ninput schema:\n{}", schema_text(&shown.input_schema));
    match &shown.output_schema {
        Some(schema) => {
            let _ = writeln!(out, "\noutput schema:\n{}", schema_text(schema));
        }
        None => out.push_str("\noutput schema: none\n"),
    }
    out
}

/// A schema as indented JSON, escaped as a JSON document is.
fn schema_text(schema: &Value) -> String {
    let pretty = serde_json::to_string_pretty(schema).unwrap_or_else(|_| schema.to_string());
    escape::json(&pretty)
}

// --- `tools diff` and `tools accept` (CON-004) ------------------------------------------------

/// A review command's failure, with its CLI code.
fn review_failure(error: ReviewError) -> Failure {
    let code = match error {
        ReviewError::Lock(_) => code::LOCK_INVALID,
        ReviewError::Io(_) => code::IO_ERROR,
        ReviewError::StoreNewer(_) => code::STORE_NEWER,
        ReviewError::StoreBusy(_) => code::STORE_BUSY,
        ReviewError::NoSuchTool(_) => code::NO_SUCH_TOOL,
        ReviewError::NotQuarantined(_) => code::NOT_QUARANTINED,
        ReviewError::StaleHash(_) => code::STALE_PIN,
        ReviewError::HoldsSecret(_) => code::HOLDS_SECRET,
    };
    Failure::new(code, error.to_string())
}

/// A pinned or listed value, as one line of JSON text.
fn value_text(value: Option<&Value>) -> String {
    value.map_or_else(|| "(none)".to_owned(), |value| value.to_string())
}

/// `callgate tools diff [<tool>]`.
async fn diff(review: &Review, args: &ArgMatches, output: Output) -> Result<(), Failure> {
    let only = args.get_one::<String>("tool").map(String::as_str);
    let changes = review.changes(only).await.map_err(review_failure)?;
    if output.json {
        let tools: Vec<Value> = changes.iter().map(change_json).collect();
        outln!("{}", escape::json(&json!({"tools": tools}).to_string()));
        return Ok(());
    }
    if output.quiet {
        return Ok(());
    }
    if changes.is_empty() {
        outln!("No tool is quarantined.");
        return Ok(());
    }
    let mut text = String::new();
    for change in &changes {
        let what = match change.kind.as_str() {
            "changed" => {
                let keys: Vec<&str> = change.fields.iter().map(|f| f.key.as_str()).collect();
                format!("changed: {}", keys.join(", "))
            }
            kind => kind.to_owned(),
        };
        let _ = writeln!(text, "{}  {what}", escape::line(&change.tool));
        if let Some(pin) = &change.pin {
            let _ = writeln!(text, "  pending pin: {pin}");
        }
        if change.holds_secret {
            let _ = writeln!(
                text,
                "  not acceptable: its listed definition holds a loaded secret's value"
            );
        }
        if let Some(refused) = &change.schema_refused {
            let _ = writeln!(text, "  refused: {}", escape::line(refused));
        }
        for field in &change.fields {
            let _ = writeln!(text, "  {}", escape::line(&field.key));
            let _ = writeln!(
                text,
                "    pinned: {}",
                escape::line(&value_text(field.pinned.as_ref()))
            );
            let _ = writeln!(
                text,
                "    listed: {}",
                escape::line(&value_text(field.listed.as_ref()))
            );
        }
    }
    out!("{text}");
    Ok(())
}

/// One pending tool, for `tools diff --json`.
fn change_json(change: &Change) -> Value {
    let fields: Vec<Value> = change
        .fields
        .iter()
        .map(|field| json!({"key": field.key, "pinned": field.pinned, "listed": field.listed}))
        .collect();
    let mut pending = json!({
        "tool": change.tool,
        "change": change.kind.as_str(),
        "pin": change.pin,
        "pinned_pin": change.pinned_pin,
        "holds_secret": change.holds_secret,
        "fields": fields,
    });
    if let Some(refused) = &change.schema_refused {
        pending["schema_refused"] = json!(refused);
    }
    pending
}

/// `callgate tools accept <tool> [--hash <pin>] | --all`.
async fn accept(review: &Review, args: &ArgMatches, output: Output) -> Result<(), Failure> {
    let target = if args.get_flag("all") {
        Target::All
    } else {
        let tool = args.get_one::<String>("tool").map_or("", String::as_str);
        Target::One(tool, args.get_one::<String>("hash").map(String::as_str))
    };
    let accepted = review.accept(target).await.map_err(review_failure)?;
    if output.json {
        let tools: Vec<Value> = accepted
            .iter()
            .map(|accepted| {
                let mut tool = json!({"tool": accepted.tool, "pin": accepted.pin});
                if let Some(refused) = &accepted.schema_refused {
                    tool["schema_refused"] = json!(refused);
                }
                tool
            })
            .collect();
        outln!("{}", escape::json(&json!({"accepted": tools}).to_string()));
        return Ok(());
    }
    if output.quiet {
        return Ok(());
    }
    if accepted.is_empty() {
        outln!("No tool is quarantined; callgate.lock is unchanged.");
    }
    for accepted in &accepted {
        match &accepted.pin {
            Some(pin) => outln!("pinned {} at {pin}", escape::line(&accepted.tool)),
            None => outln!("dropped the pin of {}", escape::line(&accepted.tool)),
        }
        if let Some(refused) = &accepted.schema_refused {
            outln!("  refused: {}", escape::line(refused));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dx_001_search_limit_defaults_as_search_tools() {
        let matches = command()
            .try_get_matches_from(["tools", "search", "x"])
            .expect("parses");
        let (_, search) = matches.subcommand().expect("search");
        assert_eq!(
            search.get_one::<u64>("limit").copied(),
            Some(DEFAULT_SEARCH_LIMIT as u64)
        );
    }
}
