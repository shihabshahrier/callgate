//! `cargo xtask bench-check` (Phase 1 gate G7, #119): runs the criterion
//! benches `gate_overhead` and `tier0_latency` of the `callgate` crate in
//! release mode, compares them with overview.md's budgets, and writes
//! `target/bench/phase1.json` for the gate script (`scripts/phase1-gate.sh`).
//!
//! - p50 is criterion's median estimate (`estimates.json`). Criterion
//!   reports no percentiles, so p99 comes from the calls each bench times one
//!   by one after criterion's run (`CALLGATE_BENCH_OUT`).
//! - The downstream server's own time is subtracted: gate overhead is
//!   `calls_call` minus `mock_alone` (the median, for p50 and p99 alike), and
//!   Tier 0 latency is `execute_code` minus `passthrough`.
//! - Timing on shared runners is noise, so CI does not run it; the box
//!   nightly does.
//!
//! `phase1.json`, schema 1:
//!
//! ```text
//! {"schema": 1, "commit": "<40 hex>", "dirty": <bool>, "at": "<YYYY-mm-ddTHH:MM:SSZ>",
//!  "machine": {"host": "...", "os": "...", "arch": "...", "cpus": <n>, "cpu": "..." | null},
//!  "benches": [{"name": "gate_overhead" | "tier0_latency",
//!               "p50_ms": <ms>, "p99_ms": <ms> | null,
//!               "budget": {"p50_ms": <ms>, "p99_ms": <ms> | null},
//!               "pass": <bool>, "measured": {"<bench>": {"median_ms": <ms>, "p99_ms": <ms>}, ...}}],
//!  "pass": <bool>}
//! ```

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

/// The crate the benches live in.
const PACKAGE: &str = "callgate";

/// One budget of overview.md's table.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Budget {
    /// The bench (criterion group) it is measured by.
    pub name: &'static str,
    /// What is measured, minus what is subtracted.
    pub measured: &'static str,
    pub baseline: &'static str,
    pub p50_ms: f64,
    pub p99_ms: Option<f64>,
}

/// overview.md, "Performance budgets", for G7.
pub const BUDGETS: &[Budget] = &[
    Budget {
        name: "gate_overhead",
        measured: "calls_call",
        baseline: "mock_alone",
        p50_ms: 1.0,
        p99_ms: Some(5.0),
    },
    Budget {
        name: "tier0_latency",
        measured: "execute_code",
        baseline: "passthrough",
        p50_ms: 50.0,
        p99_ms: None,
    },
];

/// One bench's numbers, in milliseconds.
#[derive(Debug, Clone, PartialEq)]
pub struct Measured {
    /// Criterion's median of the measured function.
    pub median_ms: f64,
    /// Criterion's median of the baseline.
    pub baseline_median_ms: f64,
    /// The 99th percentile of the measured function's one-by-one calls.
    pub p99_ms: f64,
    /// How many one-by-one calls.
    pub samples: usize,
}

/// A budget against what was measured.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub p50_ms: f64,
    pub p99_ms: Option<f64>,
    pub pass: bool,
}

impl Budget {
    /// The verdict on `measured`: the baseline's median subtracted, each
    /// number below its budget.
    pub fn judge(&self, measured: &Measured) -> Verdict {
        let p50 = measured.median_ms - measured.baseline_median_ms;
        let p99 = self
            .p99_ms
            .map(|_| measured.p99_ms - measured.baseline_median_ms);
        let pass = p50 < self.p50_ms
            && match (p99, self.p99_ms) {
                (Some(p99), Some(budget)) => p99 < budget,
                _ => true,
            };
        Verdict {
            p50_ms: p50,
            p99_ms: p99,
            pass,
        }
    }
}

/// Runs the benches and checks them; exit 1 on any miss, 2 when they could
/// not run.
pub fn check(root: &Path) -> ExitCode {
    match run(root) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(message) => {
            eprintln!("bench-check: error: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(root: &Path) -> Result<bool, String> {
    let target = target_dir(root);
    let out = target.join("bench");
    let samples = out.join("samples");
    let _ = fs::remove_dir_all(&samples);
    for budget in BUDGETS {
        // Estimates from an earlier run must not stand in for this one's.
        let _ = fs::remove_dir_all(target.join("criterion").join(budget.name));
    }
    cargo(
        root,
        &["build", "--release", "--locked", "-p", "callgate-worker"],
        &[],
    )?;
    let worker = target
        .join("release")
        .join(format!("callgate-worker{}", std::env::consts::EXE_SUFFIX));
    let mut args = vec!["bench", "--locked", "-p", PACKAGE];
    for budget in BUDGETS {
        args.extend(["--bench", budget.name]);
    }
    cargo(
        root,
        &args,
        &[
            ("CALLGATE_WORKER", worker.as_os_str()),
            ("CALLGATE_BENCH_OUT", samples.as_os_str()),
        ],
    )?;

    let mut benches = Vec::new();
    let mut pass = true;
    println!("bench-check: G7 against overview.md's budgets");
    for budget in BUDGETS {
        let measured = measure(&target, &samples, budget)?;
        let verdict = budget.judge(&measured);
        pass &= verdict.pass;
        println!("  {}", line(budget, &verdict));
        benches.push(entry(budget, &measured, &verdict));
    }
    let report = json!({
        "schema": 1,
        "commit": git(root, &["rev-parse", "HEAD"]),
        "dirty": git(root, &["status", "--porcelain"]).is_some_and(|s| !s.is_empty()),
        "at": now_utc(),
        "machine": machine(),
        "benches": benches,
        "pass": pass,
    });
    fs::create_dir_all(&out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    let path = out.join("phase1.json");
    let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())? + "\n";
    fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    println!(
        "bench-check: {} ({})",
        if pass { "within budget" } else { "over budget" },
        path.display()
    );
    Ok(pass)
}

/// One line of the report: what was measured, and the budget.
fn line(budget: &Budget, verdict: &Verdict) -> String {
    let mut text = format!(
        "{} {}: p50 {:.3} ms (budget < {} ms)",
        if verdict.pass { "ok  " } else { "FAIL" },
        budget.name,
        verdict.p50_ms,
        budget.p50_ms
    );
    if let (Some(p99), Some(limit)) = (verdict.p99_ms, budget.p99_ms) {
        text.push_str(&format!(", p99 {p99:.3} ms (budget < {limit} ms)"));
    }
    text
}

fn entry(budget: &Budget, measured: &Measured, verdict: &Verdict) -> Value {
    json!({
        "name": budget.name,
        "p50_ms": verdict.p50_ms,
        "p99_ms": verdict.p99_ms,
        "budget": {"p50_ms": budget.p50_ms, "p99_ms": budget.p99_ms},
        "pass": verdict.pass,
        "measured": {
            budget.measured: {"median_ms": measured.median_ms, "p99_ms": measured.p99_ms},
            budget.baseline: {"median_ms": measured.baseline_median_ms},
            "samples": measured.samples,
        },
    })
}

/// `budget`'s numbers from criterion's estimates and the one-by-one samples.
fn measure(target: &Path, samples: &Path, budget: &Budget) -> Result<Measured, String> {
    let estimate = |bench: &str| -> Result<f64, String> {
        let path = target
            .join("criterion")
            .join(budget.name)
            .join(bench)
            .join("new")
            .join("estimates.json");
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("no estimates at {}: {e}", path.display()))?;
        median_ms(&text).ok_or_else(|| format!("{} holds no median", path.display()))
    };
    let path = samples.join(format!("{}.{}.samples", budget.name, budget.measured));
    let text =
        fs::read_to_string(&path).map_err(|e| format!("no samples at {}: {e}", path.display()))?;
    let mut nanos =
        parse_samples(&text).ok_or_else(|| format!("{} does not parse", path.display()))?;
    let p99 = percentile(&mut nanos, 99.0).ok_or_else(|| format!("{} is empty", path.display()))?;
    Ok(Measured {
        median_ms: estimate(budget.measured)?,
        baseline_median_ms: estimate(budget.baseline)?,
        p99_ms: nanos_to_ms(p99),
        samples: nanos.len(),
    })
}

/// The median point estimate of a criterion `estimates.json`, in ms.
pub fn median_ms(estimates: &str) -> Option<f64> {
    let value: Value = serde_json::from_str(estimates).ok()?;
    let nanos = value["median"]["point_estimate"].as_f64()?;
    (nanos.is_finite() && nanos >= 0.0).then(|| nanos / 1e6)
}

/// One duration in nanoseconds per line.
pub fn parse_samples(text: &str) -> Option<Vec<u64>> {
    text.lines().map(|line| line.trim().parse().ok()).collect()
}

/// The nearest-rank `p`th percentile of `values` (sorted in place).
pub fn percentile(values: &mut [u64], p: f64) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let rank = ((p / 100.0) * values.len() as f64).ceil() as usize;
    Some(values[rank.clamp(1, values.len()) - 1])
}

#[allow(clippy::cast_precision_loss)]
fn nanos_to_ms(nanos: u64) -> f64 {
    nanos as f64 / 1e6
}

fn cargo(root: &Path, args: &[&str], env: &[(&str, &std::ffi::OsStr)]) -> Result<(), String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command.current_dir(root).args(args);
    for (key, value) in env {
        command.env(key, value);
    }
    let status = command
        .status()
        .map_err(|e| format!("cannot run cargo {}: {e}", args.join(" ")))?;
    if !status.success() {
        return Err(format!("cargo {} failed ({status})", args.join(" ")));
    }
    Ok(())
}

fn target_dir(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from)
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// The machine the numbers are from.
fn machine() -> Value {
    let host = fs::read_to_string("/etc/hostname")
        .ok()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .or_else(|| {
            let output = Command::new("hostname").output().ok()?;
            Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
        });
    let cpu = fs::read_to_string("/proc/cpuinfo").ok().and_then(|info| {
        info.lines()
            .find_map(|line| line.strip_prefix("model name"))
            .and_then(|rest| rest.split_once(':'))
            .map(|(_, model)| model.trim().to_owned())
    });
    json!({
        "host": host,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "cpus": std::thread::available_parallelism().map_or(1, usize::from),
        "cpu": cpu,
    })
}

/// Now in UTC, as `YYYY-mm-ddTHH:MM:SSZ`.
fn now_utc() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let (year, month, day) = crate::changelog::civil_from_days(days);
    let rest = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g7_criterion_medians_are_read_in_milliseconds() {
        let estimates =
            r#"{"mean":{"point_estimate":2500000.0},"median":{"point_estimate":1250000.0}}"#;
        assert_eq!(median_ms(estimates), Some(1.25));
        assert_eq!(median_ms(r#"{"mean":{"point_estimate":1.0}}"#), None);
        assert_eq!(median_ms("not json"), None);
    }

    #[test]
    fn g7_percentiles_are_nearest_rank() {
        let mut values: Vec<u64> = (1..=100).rev().collect();
        assert_eq!(percentile(&mut values, 99.0), Some(99));
        assert_eq!(percentile(&mut values, 50.0), Some(50));
        assert_eq!(percentile(&mut [7], 99.0), Some(7));
        assert_eq!(percentile(&mut [], 99.0), None);
        assert_eq!(parse_samples("10\n20\n"), Some(vec![10, 20]));
        assert_eq!(parse_samples("10\nx\n"), None);
    }

    #[test]
    fn g7_the_baseline_is_subtracted_and_every_number_is_judged() {
        let gate = BUDGETS[0];
        let measured = |median_ms: f64, p99_ms: f64| Measured {
            median_ms,
            baseline_median_ms: 0.5,
            p99_ms,
            samples: 2000,
        };
        let within = gate.judge(&measured(1.2, 3.0));
        assert!(within.pass, "{within:?}");
        assert!((within.p50_ms - 0.7).abs() < 1e-9);
        assert_eq!(within.p99_ms.map(|p| (p * 10.0).round() / 10.0), Some(2.5));
        assert!(!gate.judge(&measured(1.6, 3.0)).pass, "p50 over budget");
        assert!(!gate.judge(&measured(1.2, 5.6)).pass, "p99 over budget");
        let tier0 = BUDGETS[1];
        let verdict = tier0.judge(&measured(49.0, 400.0));
        assert!(verdict.pass && verdict.p99_ms.is_none(), "{verdict:?}");
        assert!(!tier0.judge(&measured(51.0, 0.0)).pass);
    }

    #[test]
    fn g7_times_are_utc() {
        let now = now_utc();
        assert_eq!(now.len(), 20, "{now}");
        assert!(now.ends_with('Z') && now.as_bytes()[10] == b'T', "{now}");
    }
}
