//! `callgate runs list` and `callgate runs show <id>` (JRN-002): the
//! journal's runs, read read-only. The journal is the discovered config's
//! `[journal] store`, or `--store <url>`. It holds everything redacted
//! already, so `runs` resolves no secret and starts no server; text views
//! escape control characters, since scripts, outputs and client names are
//! untrusted text.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use callgate::config;
use callgate::runs::stats::{Spread, Stats, Tally, Window};
use callgate::runs::{self, Detail, Filter, Listed, Lookup, Reader, Status};
use callgate::terminal::Unreadable;
use clap::{Arg, ArgMatches, Command, value_parser};
use serde_json::{Value, json};

use crate::{Output, codes as code, escape};

/// Most runs one listing shows.
const MAX_LIMIT: u32 = 10_000;

const RUNS_HELP: &str = "\
The journal is the config's [journal] store (the config is found as for every
command: --config FILE, $CALLGATE_CONFIG, ./callgate.toml, then the user config
directory), or --store sqlite:<path>. It is read read-only, and works while
callgate serve writes it. A run's status is ok, error, denied, waiting (for an
approval), running (not ended yet), abandoned (not ended, though its wall-time
limit and a minute have passed: callgate stopped before it could end it),
interrupted (a run that waited for an approval and went on, past its wall-time
limit and 30 seconds with no end: resume_run continues it), expired (its
approval request expired with nobody answering) or closed (one of its approval
requests is missing from the store, and callgate stopped while it ended the
run). A run whose request a person denied is denied.

Exit status:
  0  done
  1  no journal, the journal cannot be read, the config is not valid, or (show)
     no run or several runs match
  2  usage error";

const STATS_HELP: &str = "\
It prints tool names, rule ids, counts and times, and nothing else a run holds.
A run is in the window by its start, whenever its requests were answered. A run
whose journal does not verify is counted too, and the exit status is then 1.

Exit status:
  0  done
  1  no journal, the journal cannot be read, the config is not valid, or the
     journal of a run does not verify
  2  usage error";

/// `callgate runs`'s command line.
pub(crate) fn command() -> Command {
    Command::new("runs")
        .about("List, show and count the runs in the journal; reads it read-only")
        .subcommand_required(true)
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("FILE")
                .value_parser(value_parser!(PathBuf))
                .global(true)
                .help("The config file whose [journal] store to read [default: see below]"),
        )
        .arg(
            Arg::new("store")
                .long("store")
                .value_name("URL")
                .global(true)
                .value_parser(parse_store)
                .help("The journal to read, as sqlite:<path>, instead of the config's"),
        )
        .after_help(RUNS_HELP)
        .subcommand(
            Command::new("list")
                .about("List runs, newest first")
                .after_help(RUNS_HELP)
                .arg(
                    Arg::new("since")
                        .long("since")
                        .value_name("WHEN")
                        .value_parser(parse_since)
                        .help(
                            "Only runs started since WHEN: a duration ago (90s, 30m, 1h, 2d) \
                             or an RFC 3339 time (2026-11-02T23:40:00Z)",
                        ),
                )
                .arg(
                    Arg::new("status")
                        .long("status")
                        .value_name("STATUS")
                        .value_parser([
                            "ok",
                            "error",
                            "denied",
                            "waiting",
                            "running",
                            "abandoned",
                            "interrupted",
                            "expired",
                            "closed",
                        ])
                        .help("Only runs with this status"),
                )
                .arg(
                    Arg::new("limit")
                        .long("limit")
                        .value_name("N")
                        .value_parser(value_parser!(u32).range(1..=i64::from(MAX_LIMIT)))
                        .default_value("20")
                        .help("At most N runs, the newest"),
                ),
        )
        .subcommand(
            Command::new("stats")
                .about("Count approvals: how many, how each ended, and how fast")
                .after_help(STATS_HELP)
                .arg(
                    Arg::new("since")
                        .long("since")
                        .value_name("WHEN")
                        .value_parser(parse_since)
                        .help(
                            "Only runs started since WHEN: a duration ago (90s, 30m, 1h, 2d) \
                             or an RFC 3339 time (2026-11-02T23:40:00Z)",
                        ),
                )
                .arg(
                    Arg::new("until")
                        .long("until")
                        .value_name("WHEN")
                        .value_parser(parse_since)
                        .help("Only runs started before WHEN, given as --since is"),
                ),
        )
        .subcommand(
            Command::new("show")
                .about("Show one run in full: its script, calls, decisions and output")
                .after_help(RUNS_HELP)
                .arg(
                    Arg::new("id")
                        .value_name("ID")
                        .required(true)
                        .value_parser(parse_prefix)
                        .help("The run's id, or a prefix of it of at least 6 characters"),
                ),
        )
}

/// A `--store` URL, as given.
fn parse_store(text: &str) -> Result<String, String> {
    match text.strip_prefix("sqlite:") {
        Some(path) if !path.is_empty() => Ok(text.to_owned()),
        _ => Err("must be sqlite:<path>".to_owned()),
    }
}

/// When `--since` starts: a time, or a duration before now.
#[derive(Debug, Clone, Copy)]
enum Since {
    At(u64),
    Ago(Duration),
}

impl Since {
    /// The time itself. Only a duration needs the clock.
    fn ms(self) -> u64 {
        match self {
            Self::At(ms) => ms,
            Self::Ago(ago) => {
                now_ms().saturating_sub(u64::try_from(ago.as_millis()).unwrap_or(u64::MAX))
            }
        }
    }
}

fn parse_since(text: &str) -> Result<Since, String> {
    if let Some(duration) = config::parse_duration(text) {
        return Ok(Since::Ago(duration));
    }
    runs::parse_time(text).map(Since::At).ok_or_else(|| {
        "must be a duration (90s, 30m, 1h, 2d) or an RFC 3339 time with an offset \
         (2026-11-02T23:40:00Z)"
            .to_owned()
    })
}

/// A run id or a prefix of one: at least 6 characters, letters, digits
/// and `_` only.
fn parse_prefix(text: &str) -> Result<String, String> {
    if text.chars().count() < runs::MIN_PREFIX_CHARS {
        return Err(format!(
            "must be a run id or a prefix of one of at least {} characters",
            runs::MIN_PREFIX_CHARS
        ));
    }
    if text.len() > 128 || !text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("a run id has only letters, digits and `_`".to_owned());
    }
    Ok(text.to_owned())
}

/// Why `runs` failed.
struct Failure {
    code: &'static str,
    message: String,
}

impl Failure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// `callgate runs list|stats|show`.
pub(crate) fn run(args: &ArgMatches, output: Output) -> ExitCode {
    let (name, sub) = args.subcommand().expect("clap requires a subcommand");
    let what = format!("callgate runs {name}");
    let runtime = match crate::runtime::current_thread() {
        Ok(runtime) => runtime,
        Err(error) => {
            return fail(
                &what,
                &Failure::new(code::IO_ERROR, format!("cannot start a runtime: {error}")),
                output,
            );
        }
    };
    let result = runtime.block_on(async {
        let (reader, path) = open(args, output).await?;
        let done = match name {
            "list" => list(&reader, sub, output).await.map(|()| ExitCode::SUCCESS),
            "stats" => stats(&reader, sub, output).await,
            _ => show(&reader, sub, output).await,
        };
        // A store error names no file: say which journal it is.
        done.map_err(|failure| match failure.code {
            code::IO_ERROR => Failure::new(
                code::IO_ERROR,
                format!(
                    "cannot read the journal {}: {}",
                    path.display(),
                    failure.message
                ),
            ),
            _ => failure,
        })
    });
    match result {
        Ok(code) => code,
        Err(failure) => fail(&what, &failure, output),
    }
}

/// Prints `failure` on stderr, and with `--json` as the one document.
fn fail(what: &str, failure: &Failure, output: Output) -> ExitCode {
    errln!(
        "{what}: {}: {}",
        output.label("error"),
        escape::text(&failure.message)
    );
    if output.json {
        let document = json!({"error": {"code": failure.code, "message": failure.message}});
        outln!("{}", escape::json(&document.to_string()));
    }
    ExitCode::FAILURE
}

/// The file a command that only reads the journal at `path` opens: the
/// default journal under its old name when only that exists, with a note on
/// stderr that `serve` will move it (ruling Q6 on #280, on #309). Nothing
/// is moved. `runs`, `tools diff` and `accept`, and `approvals list` use it.
pub(crate) fn reading_path(path: &Path, output: Output) -> Result<PathBuf, String> {
    let reading = callgate::journal_store::for_reading(path)?;
    if let Some(note) = &reading.note
        && !output.quiet
    {
        err!("note: {}", escape::line(note));
    }
    Ok(reading.path)
}

/// The journal `--store` or the config names, opened read-only, and its path.
async fn open(args: &ArgMatches, output: Output) -> Result<(Reader, PathBuf), Failure> {
    let (path, config) = journal_path(args, output)?;
    let path = reading_path(&path, output).map_err(|error| Failure::new(code::IO_ERROR, error))?;
    if !path.exists() {
        return Err(Failure::new(
            code::JOURNAL_MISSING,
            format!(
                "there is no journal at {}; callgate serve writes it, and runs never creates \
                 one",
                path.display()
            ),
        ));
    }
    let reader = runs::open(&path, config.as_deref())
        .await
        .map_err(|error| {
            let code = match error.code() {
                "store_newer" => code::STORE_NEWER,
                "store_busy" => code::STORE_BUSY,
                _ => code::IO_ERROR,
            };
            Failure::new(code, error.to_string())
        })?;
    Ok((reader, path))
}

/// The journal to read, and the config it came from, if any.
fn journal_path(args: &ArgMatches, output: Output) -> Result<(PathBuf, Option<PathBuf>), Failure> {
    let cwd = std::env::current_dir().map_err(|error| {
        Failure::new(
            code::IO_ERROR,
            format!("cannot read the current directory: {error}"),
        )
    })?;
    if let Some(store) = args.get_one::<String>("store") {
        return config::journal_path(store, &cwd)
            .map(|path| (path, None))
            .ok_or_else(|| Failure::new(code::JOURNAL_MISSING, "--store must be sqlite:<path>"));
    }
    let flag = args.get_one::<PathBuf>("config").map(PathBuf::as_path);
    let path = match config::discover(flag) {
        Ok((path, _)) => path,
        // No config: the default journal, as serve would write it.
        Err(_) => {
            return config::default_journal_path()
                .map(|path| (path, None))
                .ok_or_else(|| {
                    Failure::new(
                        code::JOURNAL_MISSING,
                        "no config and no user data directory: pass --store sqlite:<path>",
                    )
                });
        }
    };
    let name = path.display().to_string();
    let bytes = config::read_config(&path)
        .map_err(|error| Failure::new(code::IO_ERROR, format!("cannot read {name}: {error}")))?;
    let loaded = config::load(&path, &bytes).map_err(|diagnostics| {
        err!("{}", crate::render_all(&name, &diagnostics, output));
        Failure::new(
            code::CONFIG_INVALID,
            format!("{name} is not a valid config; pass --store to read a journal anyway"),
        )
    })?;
    let journal = loaded.journal.path.ok_or_else(|| {
        Failure::new(
            code::JOURNAL_MISSING,
            format!("{name} names no journal, and no user data directory is known"),
        )
    })?;
    Ok((journal, Some(path)))
}

async fn list(reader: &Reader, args: &ArgMatches, output: Output) -> Result<(), Failure> {
    let filter = Filter {
        since_ms: args.get_one("since").copied().map(Since::ms),
        status: args
            .get_one::<String>("status")
            .and_then(|status| Status::parse(status)),
        limit: args.get_one::<u32>("limit").copied().unwrap_or(20),
    };
    let listed = runs::list(reader, &filter, now_ms())
        .await
        .map_err(|error| Failure::new(code::IO_ERROR, error.to_string()))?;
    if output.json {
        let runs: Vec<Value> = listed.iter().map(|run| run.summary.json()).collect();
        outln!("{}", escape::json(&json!({ "runs": runs }).to_string()));
    } else if !output.quiet {
        out!("{}", list_text(&listed));
    }
    Ok(())
}

/// Now on the host's clock, in ms since the Unix epoch: the one time
/// source `serve` dates runs with (#266), so `--since` and abandoned runs
/// are judged on the time the runs were dated by, the test clock included.
fn now_ms() -> u64 {
    callgate::clock::now_ms(callgate::clock::from_env().as_ref())
}

/// The text view of a listing: a header, then one aligned line per run.
fn list_text(listed: &[Listed]) -> String {
    if listed.is_empty() {
        return "no runs\n".to_owned();
    }
    let header = [
        "RUN",
        "STARTED (UTC)",
        "CLIENT",
        "MODE",
        "STATUS",
        "CALLS",
        "DURATION",
    ];
    let rows: Vec<Vec<String>> = listed
        .iter()
        .map(|run| {
            let summary = &run.summary;
            vec![
                escape::line(&run.short_id),
                summary.started_ms.map_or_else(|| "-".to_owned(), when),
                escape::line(summary.client.as_deref().unwrap_or("-")),
                escape::line(summary.mode.as_deref().unwrap_or("-")),
                summary.status.as_str().to_owned(),
                summary.calls.to_string(),
                summary.duration_ms.map_or_else(|| "-".to_owned(), took),
            ]
        })
        .collect();
    table(&header, &rows)
}

/// `header`, then `rows`, in aligned columns.
fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: &[String]| {
        let mut out = String::new();
        for (i, (cell, &width)) in cells.iter().zip(&widths).enumerate() {
            if i + 1 == cells.len() {
                out.push_str(cell);
            } else {
                let _ = write!(out, "{cell:width$}  ");
            }
        }
        out.push('\n');
        out
    };
    let mut out = line(&header.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>());
    for row in rows {
        out.push_str(&line(row));
    }
    out
}

/// `callgate runs stats` (APP-009). Runs whose journal does not verify are
/// counted, and said on stderr, which is exit 1, as `runs show` says one
/// (the ruling 8168656909 on #698).
async fn stats(reader: &Reader, args: &ArgMatches, output: Output) -> Result<ExitCode, Failure> {
    let when = |name| args.get_one(name).copied().map(Since::ms);
    let window = Window {
        since_ms: when("since"),
        until_ms: when("until"),
    };
    let stats = runs::stats::stats(reader, window)
        .await
        .map_err(|error| Failure::new(code::IO_ERROR, error.to_string()))?;
    if output.json {
        outln!("{}", escape::json(&stats.json().to_string()));
    } else if !output.quiet {
        out!("{}", stats_text(&stats));
    }
    if stats.chain_broken == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    let ids: Vec<String> = stats
        .broken_runs
        .iter()
        .map(|id| escape::line(id))
        .collect();
    let more = match stats.chain_broken - ids.len() as u64 {
        0 => String::new(),
        more => format!(", and {more} more"),
    };
    errln!(
        "callgate runs stats: {}: {}: {}: {}{more}",
        output.label("error"),
        code::RESULTS_UNREADABLE,
        unverified_runs(stats.chain_broken),
        ids.join(", "),
    );
    Ok(ExitCode::FAILURE)
}

fn unverified_runs(count: u64) -> String {
    if count == 1 {
        "the journal of 1 run does not verify".to_owned()
    } else {
        format!("the journals of {count} runs do not verify")
    }
}

/// The report for people. The first line says when a journal does not
/// verify: a report is pasted without its stderr.
fn stats_text(stats: &Stats) -> String {
    let mut out = String::new();
    if stats.chain_broken > 0 {
        let _ = writeln!(
            out,
            "{}; counted all the same, see `callgate runs show`\n",
            unverified_runs(stats.chain_broken)
        );
    }
    if stats.runs == 0 {
        out.push_str("no runs\n");
        return out;
    }
    let number = |value: Option<u64>| value.map_or_else(|| "-".to_owned(), |n| n.to_string());
    let mean = |spread: &Spread| {
        spread
            .mean()
            .map_or_else(|| "-".to_owned(), |n| n.to_string())
    };
    let spread = |spread: &Spread| {
        format!(
            "mean {}, median {}, largest {}",
            mean(spread),
            number(spread.median()),
            number(spread.max())
        )
    };
    let rate = |tally: &Tally| {
        tally
            .approve_rate()
            .map_or_else(|| "-".to_owned(), |rate| format!("{:.1}%", rate * 100.0))
    };
    let time = |ms: Option<u64>| ms.map_or_else(|| "-".to_owned(), took);
    let times = &stats.time_to_decide_ms;
    let requests = &stats.requests;
    let lines = [
        ("runs", stats.runs.to_string()),
        ("  with a request", stats.runs_with_requests.to_string()),
        ("  too many denials", stats.too_many_denials.to_string()),
        ("  refused at preview", stats.refused_at_preview.to_string()),
        (
            "requests",
            format!(
                "{} ({} call, {} plan)",
                requests.requests, stats.call_requests, stats.plan_requests
            ),
        ),
        ("  per run", spread(&stats.per_run)),
        ("  per run that asked", spread(&stats.per_asking_run)),
        ("  approved", requests.approved.to_string()),
        ("  denied", requests.denied.to_string()),
        ("  expired", stats.expired.to_string()),
        ("  unanswered", stats.unanswered.to_string()),
        ("  open", stats.open.to_string()),
        ("  approve rate", rate(requests)),
        (
            "time to decide",
            format!(
                "median {}, 90th percentile {}, longest {}",
                time(times.median()),
                time(times.percentile(90)),
                time(times.max())
            ),
        ),
        ("approved under 2 s", stats.approved_quickly.to_string()),
        (
            "longest approval row",
            stats.longest_approval_row.to_string(),
        ),
        (
            "grants",
            format!(
                "{} ({} covered no call)",
                stats.grants_given, stats.grants_covering_none
            ),
        ),
        (
            "  calls covered",
            format!(
                "{}: {}",
                stats.calls_covered.total,
                spread(&stats.calls_covered)
            ),
        ),
        ("denials", stats.denials_per_run.total.to_string()),
        ("  per run", spread(&stats.denials_per_run)),
    ];
    for (name, value) in lines {
        let _ = writeln!(out, "{name:22}  {value}");
    }
    for (what, rows) in [("TOOL", &stats.by_tool), ("RULE", &stats.by_rule)] {
        if rows.is_empty() {
            continue;
        }
        let rows: Vec<Vec<String>> = rows
            .iter()
            .map(|(name, tally)| {
                vec![
                    escape::line(name),
                    tally.requests.to_string(),
                    tally.approved.to_string(),
                    tally.denied.to_string(),
                    rate(tally),
                ]
            })
            .collect();
        out.push('\n');
        out.push_str(&table(
            &[what, "REQUESTS", "APPROVED", "DENIED", "APPROVE RATE"],
            &rows,
        ));
    }
    out
}

/// A time for people: `2026-11-02 23:40:01`, UTC.
fn when(ms: u64) -> String {
    runs::rfc3339(ms).map_or_else(|| "-".to_owned(), |time| time[..19].replacen('T', " ", 1))
}

/// A duration for people: `12 ms`, `1.5 s`.
fn took(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else {
        #[allow(clippy::cast_precision_loss)]
        let seconds = ms as f64 / 1000.0;
        format!("{seconds:.1} s")
    }
}

/// Each line of `text`, escaped and indented by two spaces.
fn indented(text: &str) -> String {
    let mut out = String::new();
    for line in escape::text(text).lines() {
        let _ = writeln!(out, "  {line}");
    }
    out
}

/// `callgate runs show`: prints the run, marked when its journal does not
/// verify, which is exit 1 (#425).
async fn show(reader: &Reader, args: &ArgMatches, output: Output) -> Result<ExitCode, Failure> {
    let prefix = args.get_one::<String>("id").expect("clap requires an id");
    let id = match runs::find(reader, prefix)
        .await
        .map_err(|error| Failure::new(code::IO_ERROR, error.to_string()))?
    {
        Lookup::Found(id) => id,
        Lookup::Missing => {
            return Err(Failure::new(
                code::RUN_NOT_FOUND,
                format!("no run in the journal starts with `{prefix}`"),
            ));
        }
        Lookup::Ambiguous(ids, more) => {
            let mut message = format!("`{prefix}` starts more than one run; give more of it:");
            for id in &ids {
                let _ = write!(message, "\n  {}", escape::line(id));
            }
            if more {
                message.push_str("\n  …");
            }
            return Err(Failure::new(code::AMBIGUOUS_RUN, message));
        }
    };
    let Some(detail) = runs::show(reader, &id, now_ms())
        .await
        .map_err(|error| Failure::new(code::IO_ERROR, error.to_string()))?
    else {
        // A grant's revocation is a chain of its own, keyed by the grant's
        // id (F9 of the review of #289). Any other id with entries is a
        // run's, whatever they now say (#425).
        let (revoked, chain) = runs::revocation(reader, &id)
            .await
            .map_err(|error| Failure::new(code::IO_ERROR, error.to_string()))?;
        if revoked.is_none() && chain.broken.is_none() {
            return Err(Failure::new(
                code::RUN_NOT_FOUND,
                format!("run `{}` has no entries", escape::line(&id)),
            ));
        }
        if output.json {
            outln!(
                "{}",
                escape::json(
                    &json!({"grant_id": id, "revoked": revoked, "chain": chain.json()}).to_string()
                )
            );
        } else if !output.quiet {
            out!("{}", marked(&format!("grant {id}"), &chain));
            outln!("grant    {}", escape::line(&id));
            match &revoked {
                Some(revoked) => outln!(
                    "revoked  by {} at {}",
                    escape::line(revoked["revoker"].as_str().unwrap_or("-")),
                    escape::line(revoked["at"].as_str().unwrap_or("-")),
                ),
                // Left out, as the line above says (#425).
                None => outln!("revoked  its record is not shown"),
            }
        }
        return Ok(verdict(&[(format!("grant {id}"), &chain)], output));
    };
    if output.json {
        outln!("{}", escape::json(&detail.json().to_string()));
    } else if !output.quiet {
        out!("{}", show_text(&detail));
    }
    let mut chains = vec![(format!("run {id}"), &detail.chain)];
    let grants = detail.grant_chains.iter();
    chains.extend(grants.map(|(grant, chain)| (format!("grant {grant}"), chain)));
    Ok(verdict(&chains, output))
}

/// What does not verify in the journal of `what`: the first place that
/// fails and why, and nothing any entry holds.
fn unverified(what: &str, broken: &runs::ChainPlace) -> String {
    format!(
        "the journal of {} does not verify: entry {}: {}",
        escape::line(what),
        broken.entry,
        broken.reason
    )
}

/// The text view's lines for a chain that does not verify: the first place
/// it fails, then each entry left out; empty for one that does.
fn marked(what: &str, chain: &runs::ChainView) -> String {
    let mut out = String::new();
    if let Some(broken) = &chain.broken {
        let _ = writeln!(out, "{}", unverified(what, broken));
        for left_out in &chain.left_out {
            let _ = writeln!(
                out,
                "not shown: entry {}: {}",
                left_out.entry, left_out.reason
            );
        }
    }
    out
}

/// The exit status of what was shown, with a line on stderr for the first
/// of `chains` that does not verify, under the code `callgate replay`
/// refuses such a run with (#425): whoever takes exit 0 for "these are the
/// records" must not get it for records that do not verify.
fn verdict(chains: &[(String, &runs::ChainView)], output: Output) -> ExitCode {
    let broken = chains
        .iter()
        .find_map(|(what, chain)| Some((what, chain.broken.as_ref()?)));
    let Some((what, broken)) = broken else {
        return ExitCode::SUCCESS;
    };
    errln!(
        "callgate runs show: {}: {}: {}",
        output.label("error"),
        code::RESULTS_UNREADABLE,
        unverified(what, broken)
    );
    ExitCode::FAILURE
}

/// The text view's line for an ask a later decision answered: its rules,
/// its code, its decision id, and the plan that did not answer it (#528).
fn asked_line(asked: &callgate::runs::AskedView) -> String {
    let mut parts = Vec::new();
    if !asked.rules.is_empty() {
        parts.push(format!("rules {}", escape::line(&asked.rules.join(", "))));
    }
    if let Some(code) = &asked.code {
        parts.push(format!("code {}", escape::line(code)));
    }
    if let Some(id) = &asked.decision_id {
        parts.push(format!("decision {}", escape::line(id)));
    }
    let mut line = parts.join(", ");
    if let Some(plan) = &asked.plan {
        line.push_str(&plan_missed(plan));
    }
    line
}

/// `, plan <approval_id> <state>`: the run's approved plan, on an ask it
/// did not answer, and why (#528; APP-001).
fn plan_missed(plan: &callgate::runs::PlanMissView) -> String {
    format!(
        ", plan {} {}",
        escape::line(plan.approval_id.as_deref().unwrap_or("-")),
        escape::line(plan.state.as_deref().unwrap_or("-"))
    )
}

/// An `approval_invalid` record's line: an answer whose token authorized
/// nothing, and why; or, when the reason is that the store could not read
/// the request's row (#588), a request that ended unread. The record does
/// not say how it ended (it expired, or its row was damaged after an
/// answer): the call's own result does.
fn invalid_approval(invalid: &Value) -> String {
    let reason = invalid["reason"].as_str().unwrap_or("-");
    let id = escape::line(invalid["approval_id"].as_str().unwrap_or("-"));
    if Unreadable::parse(reason).is_none() {
        let reason = escape::line(reason);
        return format!("{id}  an answer's token authorized nothing: {reason}");
    }
    let uncounted = if invalid["denial_counted"] == json!(false) {
        "; its denial was not counted"
    } else {
        ""
    };
    format!("{id}  the request could not be read and ended: {reason}{uncounted}")
}

/// The text view of one run: the run, its script, each call with its
/// decision and result, then its output and status.
fn show_text(detail: &Detail) -> String {
    let summary = &detail.summary;
    let mut out = marked(&format!("run {}", summary.id), &detail.chain);
    for (grant, chain) in &detail.grant_chains {
        out.push_str(&marked(&format!("grant {grant}"), chain));
    }
    let _ = writeln!(out, "run      {}", escape::line(&summary.id));
    let _ = writeln!(
        out,
        "started  {}",
        summary
            .started_ms
            .map_or_else(|| "-".to_owned(), |ms| format!("{} UTC", when(ms)))
    );
    let _ = writeln!(
        out,
        "client   {}",
        escape::line(summary.client.as_deref().unwrap_or("-"))
    );
    let mut mode = escape::line(summary.mode.as_deref().unwrap_or("-"));
    if let Some(language) = &detail.language {
        let _ = write!(mode, " ({}", escape::line(language));
        if let Some(tier) = detail.tier {
            let _ = write!(mode, ", tier {tier}");
        }
        mode.push(')');
    }
    let _ = writeln!(out, "mode     {mode}");
    let _ = writeln!(
        out,
        "took     {}",
        summary.duration_ms.map_or_else(|| "-".to_owned(), took)
    );
    if let Some(script) = &detail.script {
        let hash = escape::line(detail.script_hash.as_deref().unwrap_or("-"));
        // The stored script's own length: a store can hold scripts cut at
        // 1 MiB (before #580) and at 64 KiB.
        let cut = detail.script_cut.map_or_else(String::new, |bytes| {
            format!(", its first {} bytes of {bytes} bytes", script.len())
        });
        let _ = writeln!(out, "\nscript (sha256 {hash}{cut}):");
        out.push_str(&indented(script));
    }
    let _ = writeln!(
        out,
        "\ncalls: {}, {} not allowed",
        summary.calls, summary.denials
    );
    for call in &detail.calls {
        let caller = escape::line(call.caller.as_deref().unwrap_or("-"));
        let _ = writeln!(
            out,
            "  #{} {} ({caller})",
            call.seq,
            escape::line(&call.tool)
        );
        if !call.arguments.is_null() {
            let redacted = if call.redacted { " (redacted)" } else { "" };
            let _ = writeln!(
                out,
                "     arguments  {}{redacted}",
                escape::line(&call.arguments.to_string())
            );
        }
        match &call.decision {
            Some(decision) => {
                let mut line = escape::line(&decision.verdict);
                if !decision.rules.is_empty() {
                    let _ = write!(line, ", rules {}", escape::line(&decision.rules.join(", ")));
                }
                if let Some(code) = &decision.code {
                    let _ = write!(line, " ({})", escape::line(code));
                }
                if !decision.labels.is_empty() {
                    let labels: Vec<String> = decision
                        .labels
                        .iter()
                        .map(|l| match &l.entry {
                            Some(entry) => format!("{} ({}, {}: {entry})", l.label, l.kind, l.from),
                            None => format!("{} ({}, {})", l.label, l.kind, l.from),
                        })
                        .collect();
                    let _ = write!(line, ", labels {}", escape::line(&labels.join(", ")));
                }
                // An ask the run's approved plan did not answer (#528).
                if let Some(plan) = &decision.plan {
                    line.push_str(&plan_missed(plan));
                }
                let _ = writeln!(out, "     decision   {line}");
                // Who or what decided it (#528): what allowed an allow; on
                // any other verdict, the approval request its record names
                // (the one that refused it, or one whose approval a budget
                // then overruled: so `request`, not "decided by").
                if let Some(allowed_by) = &decision.allowed_by {
                    let mut line = escape::line(allowed_by);
                    if let Some(id) = decision.grant_id.as_ref().or(decision.approval_id.as_ref()) {
                        let _ = write!(line, " {}", escape::line(id));
                    }
                    let _ = writeln!(out, "     allowed by {line}");
                } else if let Some(approval_id) = &decision.approval_id {
                    let _ = writeln!(out, "     request    {}", escape::line(approval_id));
                }
                // The ask it answered (#528; cli.md, `asked`).
                if let Some(asked) = &decision.asked {
                    let _ = writeln!(out, "     asked      {}", asked_line(asked));
                }
            }
            None => {
                let _ = writeln!(out, "     decision   none: refused before the gate");
            }
        }
        match &call.result {
            Some(result) => {
                let mut line = escape::line(&result.status);
                if let Some(code) = &result.error_code {
                    let _ = write!(line, " ({})", escape::line(code));
                }
                if let Some(size) = result.size {
                    let _ = write!(line, ", {size} bytes");
                }
                if let Some(ms) = result.duration_ms {
                    let _ = write!(line, ", {}", took(ms));
                }
                // DAT-002: the client got only part of it.
                if let Some(truncated) = &result.truncated {
                    let returned = truncated["returned_bytes"].as_u64().unwrap_or(0);
                    let total = truncated["total_bytes"].as_u64().unwrap_or(0);
                    let _ = write!(line, ", cut to {returned} of {total} bytes for the client");
                }
                // EXE-001 (#788): made, and the script got an error for it.
                if let Some(too_deep) = &result.too_deep {
                    let depth = too_deep["depth"].as_u64().unwrap_or(0);
                    let limit = too_deep["limit"].as_u64().unwrap_or(0);
                    let _ = write!(
                        line,
                        ", nests {depth} levels, deeper than the {limit} a script is given"
                    );
                }
                match result.replayed {
                    0 => {}
                    1 => line.push_str(", served once from the record"),
                    n => {
                        let _ = write!(line, ", served {n} times from the record");
                    }
                }
                let _ = writeln!(out, "     result     {line}");
            }
            None => {
                let _ = writeln!(out, "     result     none");
            }
        }
    }
    match &detail.output {
        Some(text) => {
            let size = detail
                .output_size
                .map_or_else(String::new, |size| format!(", the answer was {size} bytes"));
            let _ = writeln!(out, "\noutput{size}:");
            out.push_str(&indented(text));
        }
        None => {
            let _ = writeln!(out, "\noutput: none");
        }
    }
    let mut status = summary.status.as_str().to_owned();
    if let Some(limit) = &detail.limit {
        let _ = write!(status, " (limit: {})", escape::line(limit));
    }
    if let Some(code) = &detail.rejected {
        let _ = write!(status, " (rejected: {})", escape::line(code));
    } else if let Some(code) = &detail.code {
        let _ = write!(status, " ({})", escape::line(code));
    }
    if !detail.refused_sites.is_empty() {
        let _ = writeln!(out, "\nrefused before it ran:");
        for refused in &detail.refused_sites {
            let line = refused["site"]["line"].as_u64().unwrap_or(0);
            let tool = escape::line(refused["tool"].as_str().unwrap_or("-"));
            let why = match (refused["code"].as_str(), refused["rule"].as_str()) {
                (Some("protected_path"), _) => "names a protected path".to_owned(),
                (_, Some(rule)) => format!("denied by rule {}", escape::line(rule)),
                (_, None) => "allowed by no rule".to_owned(),
            };
            let _ = writeln!(out, "  line {line}  {tool}  {why}");
            if let Some(more) = refused["more"].as_u64() {
                let _ = writeln!(out, "  (and {more} more)");
            }
        }
    }
    if !detail.approvals.is_empty() || !detail.approvals_invalid.is_empty() {
        let _ = writeln!(out, "\napprovals:");
        let field = |value: &Value, key: &str| escape::line(value[key].as_str().unwrap_or("-"));
        for approval in &detail.approvals {
            let items = approval["items"].as_array().map_or(0, Vec::len);
            let mut line = format!(
                "  {}  {}, {} item{}: {}",
                field(approval, "approval_id"),
                field(approval, "kind"),
                items,
                if items == 1 { "" } else { "s" },
                field(approval, "response"),
            );
            if approval["approver"].is_string() {
                let _ = write!(line, " by {}", field(approval, "approver"));
            }
            if approval["channel"].is_string() {
                let _ = write!(line, " via {}", field(approval, "channel"));
            }
            if let Some(latency) = approval["latency_ms"].as_u64() {
                let _ = write!(line, ", after {latency} ms");
            }
            let _ = writeln!(out, "{line}");
        }
        for invalid in &detail.approvals_invalid {
            let _ = writeln!(out, "  {}", invalid_approval(invalid));
        }
    }
    if !detail.grants.is_empty() || !detail.grants_invalid.is_empty() {
        let _ = writeln!(out, "\ngrants:");
        let field = |value: &Value, key: &str| escape::line(value[key].as_str().unwrap_or("-"));
        for grant in &detail.grants {
            let constraints = grant["constraints"]
                .as_object()
                .map_or_else(|| "any arguments".to_owned(), escape::constraints);
            let _ = writeln!(
                out,
                "  {}  allow {} where {constraints}, for this {}, until {}, by {} via {}",
                field(grant, "grant_id"),
                field(grant, "tool"),
                field(grant, "scope"),
                grant["expires_at"]
                    .as_str()
                    .map_or_else(|| "the run's end".to_owned(), escape::line),
                field(grant, "approver"),
                field(grant, "channel"),
            );
            if grant["revoked"].is_object() {
                let _ = writeln!(
                    out,
                    "    revoked by {} at {}",
                    field(&grant["revoked"], "revoker"),
                    field(&grant["revoked"], "at"),
                );
            }
        }
        for invalid in &detail.grants_invalid {
            let _ = writeln!(
                out,
                "  {}  a grant row failed its seal and granted nothing",
                field(invalid, "grant_id"),
            );
        }
    }
    if let Some(plan) = &detail.plan {
        // APP-001: `plan: skipped (no_channel)`.
        let _ = writeln!(
            out,
            "\nplan: {} ({})",
            escape::line(plan["state"].as_str().unwrap_or("-")),
            escape::line(plan["cause"].as_str().unwrap_or("-"))
        );
    }
    if !detail.states.is_empty() {
        // `awaiting_call_approval at 2026-…, suspended at 2026-…, running at …`
        let states: Vec<String> = detail
            .states
            .iter()
            .map(|state| {
                format!(
                    "{} at {}",
                    escape::line(state["state"].as_str().unwrap_or("-")),
                    escape::line(state["at"].as_str().unwrap_or("-"))
                )
            })
            .collect();
        let _ = writeln!(
            out,
            "
states: {}",
            states.join(", ")
        );
    }
    if !detail.joined.is_empty() {
        // A resubmission of its script joined it (#341): `<time> from <conversation>`.
        let joined: Vec<String> = detail
            .joined
            .iter()
            .map(|join| {
                let at = join["at_ms"]
                    .as_u64()
                    .and_then(callgate::runs::rfc3339)
                    .unwrap_or_else(|| "-".to_owned());
                let mut line = format!(
                    "{} from {}",
                    escape::line(&at),
                    escape::line(join["conversation"].as_str().unwrap_or("-"))
                );
                // Past 100 rows a run's joins are counted on its last one
                // (F7 of the review of #368).
                if let Some(more) = join["count"].as_u64().filter(|count| *count > 1) {
                    let _ = write!(line, " (and {} more)", more - 1);
                }
                line
            })
            .collect();
        let _ = writeln!(out, "\njoined: {}", joined.join(", "));
    }
    if let Some(type_check) = &detail.type_check {
        // EXE-005: `type check: unchecked (timeout)`.
        let _ = writeln!(
            out,
            "\ntype check: {} ({})",
            escape::line(type_check["state"].as_str().unwrap_or("-")),
            escape::line(type_check["cause"].as_str().unwrap_or("-"))
        );
    }
    if detail.unknown_entries > 0 {
        let (count, verb) = if detail.unknown_entries == 1 {
            ("1 entry".to_owned(), "was")
        } else {
            (format!("{} entries", detail.unknown_entries), "were")
        };
        let _ = writeln!(
            out,
            "\n{count} {verb} skipped: of a kind unknown to this build (a later phase's)"
        );
    }
    let _ = writeln!(out, "\nstatus: {status}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jrn_002_text_is_indented_and_escaped() {
        assert_eq!(indented("one\n\u{1b}two"), "  one\n  \\u{1b}two\n");
        assert_eq!(indented("a\u{202e}b"), "  a\\u{202e}b\n");
    }

    /// Item 4 of the design read of #588: a request that ended unread is not
    /// told as an answer's token, and a denial nobody counted is told.
    #[test]
    fn jrn_002_an_unreadable_requests_line_is_its_own() {
        let line = |reason: &str, counted: Option<bool>| {
            let mut record = json!({"approval_id": "apr_1", "reason": reason});
            if let Some(counted) = counted {
                record["denial_counted"] = json!(counted);
            }
            invalid_approval(&record)
        };
        for word in ["undecodable", "wrong_type"] {
            let said = format!("apr_1  the request could not be read and ended: {word}");
            assert_eq!(line(word, None), said);
            assert_eq!(
                line(word, Some(false)),
                format!("{said}; its denial was not counted")
            );
        }
        assert_eq!(
            line("tampered", None),
            "apr_1  an answer's token authorized nothing: tampered"
        );
    }

    #[test]
    fn jrn_002_times_and_durations_for_people() {
        assert_eq!(when(1_793_662_801_123), "2026-11-02 23:40:01");
        assert_eq!(took(12), "12 ms");
        assert_eq!(took(1500), "1.5 s");
        assert_eq!(took(61_049), "61.0 s");
    }

    #[test]
    fn jrn_002_arguments_are_checked_before_anything_runs() {
        assert!(parse_prefix("run_0").is_err(), "5 characters");
        assert!(parse_prefix("run_01").is_ok());
        assert!(parse_prefix("run_01%").is_err());
        assert!(parse_prefix("run_01\u{1b}").is_err());
        assert!(parse_store("sqlite:j.db").is_ok());
        assert!(parse_store("sqlite:").is_err());
        assert!(parse_store("postgres://x").is_err());
        assert!(matches!(parse_since("1h"), Ok(Since::Ago(d)) if d == Duration::from_secs(3600)));
        assert!(matches!(
            parse_since("2026-11-02T23:40:01.123Z"),
            Ok(Since::At(1_793_662_801_123))
        ));
        assert!(parse_since("yesterday").is_err());
        assert!(parse_since("0s").is_err());
    }
}
