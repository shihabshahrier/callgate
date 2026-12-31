//! The alternating measurement of #347's criterion 10 (the architect's
//! ruling, (a) and (d)): what one round trip to a schema worker adds to a
//! checked call, measured against a base build under the same load.
//!
//! - `cargo xtask bench-ab-build <dir>` builds this checkout's bench
//!   binaries (`gate_overhead`, `tier0_latency`) and workers in release and
//!   copies them into `<dir>`. Run it at each revision (the base, then the
//!   head), each into its own directory. A revision without
//!   `crates/callgate-schema` has no schema worker to copy.
//! - `cargo xtask bench-ab <base-dir> <head-dir>` runs the two builds one
//!   after the other, three rounds, from per-call samples
//!   (`CALLGATE_BENCH_OUT`). A round counts only when the 1-minute load is
//!   under 4 at its start and its end: it waits for a quiet box, and runs a
//!   round again when the load rose meanwhile. It reports, per round and
//!   build, the load, a direct call's gate overhead (`calls_call` less the
//!   median of `mock_alone`) and a call's from a script (`tier0_latency`),
//!   at p50 and p99, and what the head adds at p50. Never run it beside
//!   another heavy job: the load gate cannot see your own.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use serde_json::Value;

use crate::bench::{load, parse_samples, percentile};

/// Rounds that must count.
const ROUNDS: usize = 3;

/// The highest 1-minute load a round may start or end at.
const MAX_LOAD: f64 = 4.0;

/// The added p50 a direct call may cost (criterion 10), in microseconds.
const LINE_US: f64 = 300.0;

/// The bench binaries and workers a build directory holds.
const BENCHES: [&str; 2] = ["gate_overhead", "tier0_latency"];

pub(crate) fn build(root: &Path, out: &Path) -> ExitCode {
    match build_into(root, out) {
        Ok(()) => {
            println!("bench-ab-build: {}", out.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("bench-ab-build: {error}");
            ExitCode::FAILURE
        }
    }
}

fn build_into(root: &Path, out: &Path) -> Result<(), String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let schema = root.join("crates/callgate-schema").is_dir();
    // The type checker (EXE-005), at a commit that has it: the benches then
    // check each script as `serve` does (#661).
    let typecheck = root.join("crates/callgate-typecheck").is_dir();
    let mut workers = Command::new(&cargo);
    workers.current_dir(root).args([
        "build",
        "--release",
        "--locked",
        "-p",
        "callgate-cli",
        "--bin",
        "callgate-worker",
    ]);
    if typecheck {
        workers.args(["--bin", "callgate-typecheck"]);
    }
    if schema {
        workers.args(["-p", "callgate-schema", "--bin", "callgate-schema-worker"]);
    }
    if !workers.status().map_err(|e| e.to_string())?.success() {
        return Err("building the workers failed".into());
    }
    let output = Command::new(&cargo)
        .current_dir(root)
        .args([
            "bench",
            "--no-run",
            "--locked",
            "-p",
            "callgate",
            "--bench",
            "gate_overhead",
            "--bench",
            "tier0_latency",
            "--message-format",
            "json",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "building the benches failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (name, path) in bench_executables(&String::from_utf8_lossy(&output.stdout)) {
        fs::copy(&path, out.join(&name)).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let release = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| root.join("target"), PathBuf::from)
        .join("release");
    let mut names = vec!["callgate-worker"];
    if schema {
        names.push("callgate-schema-worker");
    }
    if typecheck {
        names.push("callgate-typecheck");
    }
    for name in names {
        let name = format!("{name}{}", std::env::consts::EXE_SUFFIX);
        fs::copy(release.join(&name), out.join(&name)).map_err(|e| format!("{name}: {e}"))?;
    }
    for bench in BENCHES {
        if !out.join(bench).is_file() {
            return Err(format!("no {bench} bench was built"));
        }
    }
    Ok(())
}

/// The bench executables in cargo's `--message-format json` output, by
/// target name.
pub(crate) fn bench_executables(messages: &str) -> Vec<(String, PathBuf)> {
    messages
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|message| message["reason"] == "compiler-artifact")
        .filter(|message| {
            message["target"]["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "bench"))
        })
        .filter_map(|message| {
            let name = message["target"]["name"].as_str()?.to_owned();
            let path = PathBuf::from(message["executable"].as_str()?);
            BENCHES.contains(&name.as_str()).then_some((name, path))
        })
        .collect()
}

/// One build's numbers in one round, in microseconds.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Figures {
    pub(crate) direct: (f64, f64),
    pub(crate) passthrough: (f64, f64),
    pub(crate) script: (f64, f64),
}

/// A direct call's gate overhead at p50 and p99: `calls` less the median
/// of `mock`, in microseconds.
pub(crate) fn overhead(calls: &[u64], mock: &[u64]) -> Option<(f64, f64)> {
    let base = percentile(&mut mock.to_vec(), 50.0)?;
    let p50 = percentile(&mut calls.to_vec(), 50.0)?;
    let p99 = percentile(&mut calls.to_vec(), 99.0)?;
    Some((
        micros(p50.saturating_sub(base)),
        micros(p99.saturating_sub(base)),
    ))
}

/// p50 and p99 of `samples`, in microseconds.
fn p50_p99(samples: &[u64]) -> Option<(f64, f64)> {
    Some((
        micros(percentile(&mut samples.to_vec(), 50.0)?),
        micros(percentile(&mut samples.to_vec(), 99.0)?),
    ))
}

#[allow(clippy::cast_precision_loss)]
fn micros(nanos: u64) -> f64 {
    nanos as f64 / 1e3
}

/// Whether a round that started and ended at these loads counts.
pub(crate) fn counts(start: f64, end: f64) -> bool {
    start < MAX_LOAD && end < MAX_LOAD
}

pub(crate) fn run(base: &Path, head: &Path) -> ExitCode {
    match measure(base, head) {
        Ok(passed) if passed => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("bench-ab: {error}");
            ExitCode::FAILURE
        }
    }
}

fn measure(base: &Path, head: &Path) -> Result<bool, String> {
    let scratch = std::env::temp_dir().join(format!("callgate-bench-ab-{}", std::process::id()));
    let mut rounds: Vec<(f64, f64, Figures, Figures)> = Vec::new();
    let mut attempt = 0;
    while rounds.len() < ROUNDS {
        attempt += 1;
        let start = quiet();
        let base_figures = one(base, &scratch.join(format!("base-{attempt}")))?;
        let head_figures = one(head, &scratch.join(format!("head-{attempt}")))?;
        let end = load().unwrap_or(f64::INFINITY);
        if counts(start, end) {
            rounds.push((start, end, base_figures, head_figures));
        } else {
            println!(
                "bench-ab: round {attempt} discarded: load {start:.2} at its start, {end:.2} at its end"
            );
        }
    }
    let _ = fs::remove_dir_all(&scratch);
    println!(
        "| Round | Load (start, end) | Build | Direct p50 | Direct p99 | Passthrough p50 | Passthrough p99 | Script p50 | Script p99 |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    let mut added = Vec::new();
    for (n, (start, end, base_figures, head_figures)) in rounds.iter().enumerate() {
        for (build, figures) in [("base", base_figures), ("head", head_figures)] {
            println!(
                "| {} | {start:.2}, {end:.2} | {build} | {:.0} µs | {:.0} µs | {:.0} µs | {:.0} µs | {:.0} µs | {:.0} µs |",
                n + 1,
                figures.direct.0,
                figures.direct.1,
                figures.passthrough.0,
                figures.passthrough.1,
                figures.script.0,
                figures.script.1
            );
        }
        added.push(head_figures.direct.0 - base_figures.direct.0);
    }
    added.sort_by(f64::total_cmp);
    let median = added[added.len() / 2];
    let passed = median <= LINE_US;
    println!(
        "bench-ab: a direct call's added p50, by round: {}; median {median:.0} µs ({} the {LINE_US:.0} µs line)",
        added
            .iter()
            .map(|a| format!("{a:.0} µs"))
            .collect::<Vec<_>>()
            .join(", "),
        if passed { "within" } else { "over" }
    );
    Ok(passed)
}

/// Waits until the 1-minute load is under [`MAX_LOAD`], and gives it.
fn quiet() -> f64 {
    loop {
        let now = load().unwrap_or(f64::INFINITY);
        if now < MAX_LOAD {
            return now;
        }
        println!("bench-ab: load {now:.2}, waiting for under {MAX_LOAD}");
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// One build's run of both benches, its samples in `samples`.
fn one(build: &Path, samples: &Path) -> Result<Figures, String> {
    fs::create_dir_all(samples).map_err(|e| e.to_string())?;
    let worker = build.join(format!("callgate-worker{}", std::env::consts::EXE_SUFFIX));
    let schema_worker = build.join(format!(
        "callgate-schema-worker{}",
        std::env::consts::EXE_SUFFIX
    ));
    let typecheck = build.join(format!(
        "callgate-typecheck{}",
        std::env::consts::EXE_SUFFIX
    ));
    for (bench, filter) in [
        ("gate_overhead", "gate_overhead/(mock_alone|calls_call)$"),
        ("tier0_latency", "tier0_latency/"),
    ] {
        let mut command = Command::new(build.join(bench));
        command
            .args(["--bench", filter])
            .env("CALLGATE_WORKER", &worker)
            .env("CALLGATE_BENCH_OUT", samples)
            .env("CRITERION_HOME", samples.join("criterion"));
        if schema_worker.is_file() {
            command.env("CALLGATE_SCHEMA_WORKER", &schema_worker);
        }
        if typecheck.is_file() {
            command.env("CALLGATE_TYPECHECK", &typecheck);
        }
        let status = command
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("{}: {e}", build.join(bench).display()))?;
        if !status.success() {
            return Err(format!("{} failed ({status})", build.join(bench).display()));
        }
    }
    let read = |name: &str| -> Result<Vec<u64>, String> {
        let path = samples.join(format!("{name}.samples"));
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        parse_samples(&text).ok_or_else(|| format!("{}: not samples", path.display()))
    };
    let missing = |what: &str| format!("no {what} samples");
    Ok(Figures {
        direct: overhead(
            &read("gate_overhead.calls_call")?,
            &read("gate_overhead.mock_alone")?,
        )
        .ok_or_else(|| missing("gate_overhead"))?,
        passthrough: p50_p99(&read("tier0_latency.passthrough")?)
            .ok_or_else(|| missing("passthrough"))?,
        script: p50_p99(&read("tier0_latency.execute_code")?)
            .ok_or_else(|| missing("execute_code"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gat_002_the_overhead_is_calls_less_the_median_of_the_mock() {
        let mock = [400_000, 500_000, 600_000];
        let calls: Vec<u64> = (1..=100).map(|n| 500_000 + n * 1_000).collect();
        let (p50, p99) = overhead(&calls, &mock).expect("figures");
        assert_eq!(p50, 50.0);
        assert_eq!(p99, 99.0);
        assert_eq!(overhead(&[], &mock), None);
    }

    #[test]
    fn gat_002_a_round_counts_only_under_load_4_at_both_ends() {
        assert!(counts(3.5, 3.9));
        assert!(!counts(4.0, 3.0));
        assert!(!counts(3.0, 4.5));
    }

    #[test]
    fn gat_002_the_benches_are_read_from_cargos_messages() {
        let messages = concat!(
            r#"{"reason":"compiler-artifact","target":{"name":"gate_overhead","kind":["bench"]},"executable":"/t/gate_overhead-1"}"#,
            "\n",
            r#"{"reason":"compiler-artifact","target":{"name":"callgate","kind":["lib"]},"executable":null}"#,
            "\n",
            r#"{"reason":"compiler-artifact","target":{"name":"gate_check","kind":["bench"]},"executable":"/t/gate_check-1"}"#,
            "\n",
            r#"{"reason":"build-finished","success":true}"#,
        );
        assert_eq!(
            bench_executables(messages),
            [(
                "gate_overhead".to_owned(),
                PathBuf::from("/t/gate_overhead-1")
            )]
        );
    }
}
