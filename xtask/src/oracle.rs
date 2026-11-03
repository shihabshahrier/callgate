//! `cargo xtask oracle-diff <cases.json> <out.json>` (#156;
//! docs/reference/oracle-diff.md): runs the oracle differential harness,
//! `crates/callgate/tests/oracle_diff.rs`, on a cases file, so BikroyBuddy's
//! maintainers have one command. The harness decides each case with
//! callgate's own config loader and gate, and writes the results to
//! `out.json`.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

pub(crate) fn run(root: &Path, cases: &str, out: &str) -> ExitCode {
    match run_harness(root, cases, out) {
        Ok(out) => {
            println!("oracle-diff: wrote {}", out.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("oracle-diff: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_harness(root: &Path, cases: &str, out: &str) -> Result<PathBuf, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("the current directory: {e}"))?;
    let cases = cwd.join(cases);
    if !cases.is_file() {
        return Err(format!("{}: no such file", cases.display()));
    }
    let out = cwd.join(out);
    match out.parent() {
        Some(parent) if parent.as_os_str().is_empty() || parent.is_dir() => {}
        Some(parent) => return Err(format!("{}: no such directory", parent.display())),
        None => return Err(format!("{}: not a file path", out.display())),
    }
    // A failed run must not leave an earlier run's results looking current.
    match std::fs::remove_file(&out) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", out.display())),
    }
    let status = Command::new(env!("CARGO"))
        .args([
            "test",
            "--quiet",
            "--locked",
            "-p",
            "callgate",
            "--test",
            "oracle_diff",
            "--",
            "--exact",
            "oracle_differential",
            // The harness's refusal, its panic message, goes to stderr.
            "--nocapture",
        ])
        .env("ORACLE_CASES", &cases)
        .env("ORACLE_OUT", &out)
        .current_dir(root)
        .status()
        .map_err(|e| format!("cargo test: {e}"))?;
    if !status.success() {
        return Err(format!(
            "the harness failed ({status}); its message, on stderr above, says which case and \
             what is wrong"
        ));
    }
    if !out.is_file() {
        return Err(format!("the harness wrote no {}", out.display()));
    }
    Ok(out)
}
