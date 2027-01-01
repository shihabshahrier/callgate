//! `callgate replay <run>` (JRN-005; cli.md, "callgate replay"): re-runs a
//! recorded script in a fresh sandboxed worker, serves every call from the
//! run's recorded results, and compares the output with the recording. It
//! reads the journal read-only, resolves `callgate.result-key` and no other
//! secret, starts no server, and writes nothing. What it prints of the
//! script and its output is untrusted text, escaped.

use std::path::PathBuf;
use std::process::ExitCode;

use callgate::config;
use callgate::replay::{Refusal, Replayed};
use callgate::runs::{self, Lookup};
use clap::{Arg, ArgMatches, Command, value_parser};
use serde_json::{Value, json};

use crate::{Output, codes as code, escape};

const REPLAY_HELP: &str = "\
The run is replayed from the config's [journal] store (the config is found as
for every command: --config FILE, $CALLGATE_CONFIG, ./callgate.toml, then the
user config directory). The replay runs the recorded script in a fresh worker
with the run's seed, clock, limits and stubs, and answers every call with the
outcome the run recorded: no server is started and nothing is sent. Only a
code-mode run that recorded its results can be replayed (results are recorded
when approvals are in use, or with [journal] record_results = true). It reads
the secret callgate.result-key and no other, and writes nothing.

Exit status:
  0  the output matches the recording
  1  it does not (a diff is printed), the script made a call the record does
     not hold, or the run cannot be replayed
  2  usage error";

/// `callgate replay`'s command line.
pub(crate) fn command() -> Command {
    Command::new("replay")
        .about("Re-run a recorded script against its recorded results, and compare its output")
        .arg(
            Arg::new("run")
                .value_name("RUN")
                .required(true)
                .value_parser(parse_prefix)
                .help("The run's id, or a prefix of it of at least 6 characters"),
        )
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("FILE")
                .value_parser(value_parser!(PathBuf))
                .help("The config file whose journal and secrets to read [default: see below]"),
        )
        .after_help(REPLAY_HELP)
}

/// A run id or a prefix of one, as `runs show` takes it.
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

/// `callgate replay <run>`.
pub(crate) fn run(args: &ArgMatches, output: Output) -> ExitCode {
    // It starts a script's worker: no env-backend secret stays in its
    // exec-time environment, where an escaped script could read it (#111,
    // #312; F5 of the review of #277).
    #[cfg(unix)]
    if let Err(message) = crate::reexec::without_env_secrets() {
        return fail(&Refusal::io(message), output);
    }
    let runtime = match crate::runtime::multi_thread_of(2) {
        Ok(runtime) => runtime,
        Err(error) => {
            return fail(
                &Refusal::io(format!("cannot start a runtime: {error}")),
                output,
            );
        }
    };
    // Ctrl-C or SIGTERM ends the replay (#629; the architect's ruling
    // 8139799145 on #651), as it ends doctor: the worker leads a process
    // group of its own, so a terminal's Ctrl-C reaches replay only, and
    // replay ends it. Dropping the replay drops its worker
    // (`kill_on_drop`); replay has written nothing, and writes no result
    // for the replay it did not finish.
    let replayed = runtime.block_on(async {
        tokio::select! {
            replayed = replay(args, output) => Ok(replayed),
            stop = crate::stop_signal() => Err(stop),
        }
    });
    // The answer first: each write of it is flushed. Then `runtime`'s drop
    // stops it without a wait for its threads (`crate::runtime`, #682).
    // What can still run there then has nothing left to do for the replay,
    // which writes nothing: the wait for its worker, already killed, and
    // the read of the worker's stderr.
    match replayed {
        Ok(Ok(replayed)) => report(&replayed, output),
        Ok(Err(refusal)) => fail(&refusal, output),
        Err(stop) => {
            // A blocking task (the journal's reader) must not hold the
            // exit.
            runtime.shutdown_background();
            stopped(stop, output)
        }
    }
}

/// Ctrl-C or SIGTERM stopped the replay: the shared `interrupted` error,
/// on stderr and, with `--json`, as the document, and exit 130 (143 on
/// SIGTERM), as doctor exits.
fn stopped(stop: crate::Stop, output: Output) -> ExitCode {
    let message = format!(
        "stopped by {}; the worker it started was stopped",
        stop.name()
    );
    errln!("callgate replay: {}: {message}", output.label("error"));
    if output.json {
        let document = json!({"error": {"code": code::INTERRUPTED, "message": message}});
        outln!("{}", escape::json(&document.to_string()));
    }
    ExitCode::from(stop.status())
}

async fn replay(args: &ArgMatches, output: Output) -> Result<Replayed, Refusal> {
    let flag = args.get_one::<PathBuf>("config").map(PathBuf::as_path);
    let (path, _) = config::discover(flag).map_err(|_| {
        Refusal::coded(
            code::CONFIG_INVALID,
            "no config found: run in a directory with callgate.toml, or pass --config <FILE>",
        )
    })?;
    let name = path.display().to_string();
    let bytes = config::read_config(&path)
        .map_err(|error| Refusal::io(format!("cannot read {name}: {error}")))?;
    let loaded = config::load(&path, &bytes).map_err(|diagnostics| {
        err!("{}", crate::render_all(&name, &diagnostics, output));
        Refusal::coded(
            code::CONFIG_INVALID,
            format!("{name} is not a valid config"),
        )
    })?;
    let journal = loaded.journal.path.clone().ok_or_else(|| {
        Refusal::coded(
            code::JOURNAL_MISSING,
            format!("{name} names no journal, and no user data directory is known"),
        )
    })?;
    if !journal.exists() {
        return Err(Refusal::coded(
            code::JOURNAL_MISSING,
            format!(
                "there is no journal at {}; callgate serve writes it, and replay never creates \
                 one",
                journal.display()
            ),
        ));
    }
    let reader = runs::open(&journal, Some(&path))
        .await
        .map_err(|error| Refusal::coded(error.code(), error.to_string()))?;
    let prefix = args.get_one::<String>("run").expect("clap requires RUN");
    let run_id = match runs::find(&reader, prefix)
        .await
        .map_err(|error| Refusal::coded(error.code(), error.to_string()))?
    {
        Lookup::Found(id) => id,
        Lookup::Missing => {
            return Err(Refusal::coded(
                code::RUN_NOT_FOUND,
                format!("no run in {} starts with {prefix}", journal.display()),
            ));
        }
        Lookup::Ambiguous(ids, more) => {
            let more = if more { ", and more" } else { "" };
            return Err(Refusal::coded(
                code::AMBIGUOUS_RUN,
                format!(
                    "several runs start with {prefix}: {}{more}; give more of the id",
                    ids.join(", ")
                ),
            ));
        }
    };
    let key = callgate::replay::result_key(&loaded.secrets).await?;
    let worker = callgate::serve::worker_path().map_err(Refusal::io)?;
    callgate::replay::replay(&reader, &run_id, &key, &worker).await
}

/// Prints what the replay gave: exit 0 when it matched, 1 otherwise.
fn report(replayed: &Replayed, output: Output) -> ExitCode {
    if output.json {
        let mut document = json!({
            "run_id": replayed.run_id,
            "matched": replayed.matched,
            "output": replayed.output,
            "output_bytes": replayed.output_bytes,
            "recorded_output": replayed.recorded_output,
            "recorded_bytes": replayed.recorded_bytes,
            "end": replayed.end.json(),
            "recorded_end": replayed.recorded_end.json(),
        });
        if let Some(diverged) = &replayed.divergence {
            let mut divergence = json!({
                "sequence": diverged.sequence,
                "tool": diverged.tool,
                "redacted": diverged.redacted,
            });
            if let Some(hash) = &diverged.args_hash {
                divergence["args_hash"] = json!(hash);
            }
            document["divergence"] = divergence;
        }
        if let Some(missed) = &replayed.missed {
            document["missed"] = json!({"sequence": missed.sequence, "tool": missed.tool});
        }
        outln!("{}", escape::json(&document.to_string()));
    }
    if replayed.matched {
        if !output.json && !output.quiet {
            outln!(
                "run {}: the replay matches the recording ({} bytes printed)",
                replayed.run_id,
                replayed.output_bytes
            );
        }
        return ExitCode::SUCCESS;
    }
    let text = differences(replayed).join("\n");
    if output.json {
        errln!("callgate replay: {}: {text}", output.label("error"));
    } else {
        outln!("{text}");
    }
    ExitCode::FAILURE
}

/// What differed between the replay and the recording, one finding each
/// (F1 of the review of #277): a call the record lacks or cannot match, a
/// recorded call not made, another end, and the output.
fn differences(replayed: &Replayed) -> Vec<String> {
    let run = &replayed.run_id;
    let mut found = Vec::new();
    match &replayed.divergence {
        // L1 of the review of #277: the record holds this call, but cannot
        // be matched without the key it was bound by.
        Some(diverged) if diverged.redacted => found.push(format!(
            "run {run}: the replay stopped at call #{} to `{}`: the record's arguments for that \
             call are redacted, bound by their MAC under the journal MAC key, which replay never \
             loads, so it cannot match them",
            diverged.sequence,
            escape::line(&diverged.tool),
        )),
        Some(diverged) => found.push(format!(
            "run {run}: the replay made call #{} to `{}` (arguments hash {}), which the record \
             does not hold, and stopped there",
            diverged.sequence,
            escape::line(&diverged.tool),
            diverged.args_hash.as_deref().unwrap_or("-"),
        )),
        None => {}
    }
    if let Some(missed) = &replayed.missed {
        found.push(format!(
            "run {run}: the replay did not make recorded call #{} to `{}`",
            missed.sequence,
            escape::line(&missed.tool),
        ));
    }
    if replayed.divergence.is_none() && replayed.end != replayed.recorded_end {
        let (end, recorded) = (replayed.end.text(), replayed.recorded_end.text());
        if end != recorded {
            found.push(format!(
                "run {run}: the replay ended `{}`, and the recording ended `{}`",
                escape::line(&end),
                escape::line(&recorded),
            ));
        }
    }
    // A stored run ended at its refusal kept no output to compare.
    let output_differs = replayed
        .recorded_output
        .as_deref()
        .is_some_and(|recorded| recorded != replayed.output)
        || replayed
            .recorded_bytes
            .is_some_and(|bytes| bytes != replayed.output_bytes);
    if output_differs {
        found.push(format!(
            "run {run}: the replay's output differs from the recording\n{}",
            diff(replayed)
        ));
    }
    if found.is_empty() {
        found.push(format!(
            "run {run}: the replay does not match the recording"
        ));
    }
    found
}

/// The recorded output and the replay's, each line escaped and marked: `-`
/// for the recording, `+` for the replay, `=` for a line both hold at the
/// same place; then the sizes when they differ.
fn diff(replayed: &Replayed) -> String {
    let recorded = replayed.recorded_output.as_deref().unwrap_or("");
    let old: Vec<&str> = recorded.split_inclusive('\n').collect();
    let new: Vec<&str> = replayed.output.split_inclusive('\n').collect();
    let mut text = String::from("--- recorded\n+++ replayed\n");
    for at in 0..old.len().max(new.len()) {
        match (old.get(at), new.get(at)) {
            (Some(a), Some(b)) if a == b => {
                text.push_str(&format!("= {}\n", escape::line(a.trim_end_matches('\n'))));
            }
            (a, b) => {
                if let Some(a) = a {
                    text.push_str(&format!("- {}\n", escape::line(a.trim_end_matches('\n'))));
                }
                if let Some(b) = b {
                    text.push_str(&format!("+ {}\n", escape::line(b.trim_end_matches('\n'))));
                }
            }
        }
    }
    if replayed.recorded_bytes != Some(replayed.output_bytes) {
        let recorded = replayed
            .recorded_bytes
            .map_or_else(|| "not recorded".to_owned(), |bytes| bytes.to_string());
        text.push_str(&format!(
            "bytes printed: recorded {recorded}, replayed {}\n",
            replayed.output_bytes
        ));
    }
    text
}

/// The CLI code of `refusal`, as codes.rs and cli.md list it: only those
/// are printed.
fn code_of(refusal: &Refusal) -> &'static str {
    match refusal.code {
        "not_a_script_run" => code::NOT_A_SCRIPT_RUN,
        "script_truncated" => code::SCRIPT_TRUNCATED,
        "script_redacted" => code::SCRIPT_REDACTED,
        "results_missing" => code::RESULTS_MISSING,
        "results_unreadable" => code::RESULTS_UNREADABLE,
        "run_not_finished" => code::RUN_NOT_FINISHED,
        "output_missing" => code::OUTPUT_MISSING,
        "output_redacted" => code::OUTPUT_REDACTED,
        "secret_missing" => code::SECRET_MISSING,
        "config_invalid" => code::CONFIG_INVALID,
        "journal_missing" => code::JOURNAL_MISSING,
        "run_not_found" => code::RUN_NOT_FOUND,
        "ambiguous_run" => code::AMBIGUOUS_RUN,
        "store_newer" => code::STORE_NEWER,
        "store_busy" => code::STORE_BUSY,
        _ => code::IO_ERROR,
    }
}

/// Prints `refusal` on stderr, and with `--json` as the one document.
fn fail(refusal: &Refusal, output: Output) -> ExitCode {
    errln!(
        "callgate replay: {}: {}",
        output.label("error"),
        escape::text(&refusal.message)
    );
    if let Some(hint) = &refusal.hint {
        errln!("  hint: {}", escape::text(hint));
    }
    if output.json {
        let mut error = json!({"code": code_of(refusal), "message": refusal.message});
        if let Some(hint) = &refusal.hint {
            error["hint"] = Value::from(hint.as_str());
        }
        if let Some(sequence) = refusal.sequence {
            error["sequence"] = Value::from(sequence);
        }
        outln!("{}", escape::json(&json!({ "error": error }).to_string()));
    }
    ExitCode::FAILURE
}
