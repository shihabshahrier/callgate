//! `cargo xtask protected-diff` (GAT-002, invariant I4; probe round 3 on
//! #309): the random-input differential for the gate's protected-path
//! check. `fuzz/rv309b/differential.py` generates strings and reads
//! each with real Node (`readers.js`) and Python readers and a model of
//! Linux's `/proc` links; whenever a reader opens a protected path, the
//! gate must refuse the string. It replays the corpus of earlier misses
//! (`misses.jsonl`), then runs [`CASES`] new cases at seed [`SEED`]. A
//! miss of a protected file or a process file fails it; a directory miss
//! is reported, and does not, as it is the documented residual (gate.md,
//! "Protected paths"). `protected-diff-gate` is the gate's side: the layout the
//! differential's readers assume, read over stdin.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::{Command, ExitCode};

use callgate_gate::ProtectedPaths;

/// New cases each run: CI's budget.
pub const CASES: u64 = 100_000;

/// The fixed seed of CI's run.
pub const SEED: u64 = 309;

/// The layout the differential's readers assume: the project `/p` (the
/// config's directory and the working directory, canonical `/real/p`),
/// the journal in `/p/state`, the `file` secrets in `/p/secrets`, the state
/// directory under `/home/u`.
fn paths() -> ProtectedPaths {
    ProtectedPaths::new(
        [
            "/p/callgate.toml",
            "/p/rules.toml",
            "/p/callgate.lock",
            "/p/state/journal.db",
            "/p/state/journal.db-wal",
            "/p/state/journal.db-shm",
            "/p/state/journal.db-journal",
            "/p/secrets/secrets.toml",
        ]
        .map(str::to_owned),
        ["/p/state", "/p/secrets", "/home/u/.local/share/callgate"].map(str::to_owned),
        "/p".to_owned(),
        Some("/home/u".to_owned()),
    )
    .working_in(["/real/p".to_owned()])
}

/// The gate's side of the differential: JSON strings, one per line; a
/// `null` line ends a batch, and the batch's answers follow, one line
/// each: `1` when the gate refuses the string, `0` when not. `named_in`
/// must agree with `names`.
pub fn gate() -> ExitCode {
    let paths = paths();
    let mut out = String::new();
    let mut stdout = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else {
            return ExitCode::FAILURE;
        };
        if line == "null" {
            if stdout.write_all(out.as_bytes()).is_err() || stdout.flush().is_err() {
                return ExitCode::FAILURE;
            }
            out.clear();
            continue;
        }
        let Ok(text) = serde_json::from_str::<String>(&line) else {
            eprintln!("protected-diff-gate: not a JSON string: {line}");
            return ExitCode::FAILURE;
        };
        let named = paths.names(&text);
        let args = serde_json::json!({ "path": text });
        if paths.named_in(&args).is_some() != named {
            eprintln!("protected-diff-gate: names and named_in disagree on {line}");
            return ExitCode::FAILURE;
        }
        out.push(if named { '1' } else { '0' });
        out.push('\n');
    }
    ExitCode::SUCCESS
}

/// Replays the corpus of misses, then runs `cases` new cases at `seed`;
/// fails on a protected-file or process-file miss, when fewer cases ran
/// than asked, or when `python3` or `node` is missing.
pub fn run(root: &Path, cases: u64, seed: u64) -> ExitCode {
    let dir = root.join("fuzz/rv309b");
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("protected-diff: cannot find the xtask binary");
        return ExitCode::FAILURE;
    };
    for tool in ["python3", "node"] {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("protected-diff: `{tool}` is needed and was not found");
            return ExitCode::FAILURE;
        }
    }
    let gate = format!("{} protected-diff-gate", exe.display());
    let differential = dir.join("differential.py");
    let readers = dir.join("readers.js");
    let base = |extra: &[&str]| {
        let mut command = Command::new("python3");
        command
            .arg("-I")
            .arg(&differential)
            .arg("--gate")
            .arg(&gate)
            .arg("--node")
            .arg(&readers)
            // Within the bench job's 30 minutes; a run cut short fails.
            .args(["--strict", "--minimize", "2", "--minutes", "20"])
            .args(extra);
        command
    };
    let corpus = dir.join("misses.jsonl");
    let mut steps = Vec::new();
    if corpus.exists() {
        let mut replay = base(&["--corpus"]);
        replay.arg(&corpus);
        steps.push(("the corpus of earlier misses", replay));
    }
    let (cases, seed) = (cases.to_string(), seed.to_string());
    steps.push(("new cases", base(&["--cases", &cases, "--seed", &seed])));
    for (what, mut command) in steps {
        eprintln!("protected-diff: {what}");
        match command.status() {
            Ok(status) if status.success() => {}
            Ok(_) => {
                eprintln!("protected-diff: {what}: the gate let through what a reader opens");
                return ExitCode::FAILURE;
            }
            Err(error) => {
                eprintln!("protected-diff: cannot run the differential: {error}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}
