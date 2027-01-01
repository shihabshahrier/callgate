//! `cargo xtask bench-check` (Phase 1 gate G7, #119): runs the criterion
//! benches `gate_overhead`, `tier0_latency` and `gate_check` (GAT-003) of
//! the `callgate` crate in release mode, compares them with overview.md's
//! budgets, and writes `target/bench/phase1.json` for the gate script
//! (`scripts/phase1-gate.sh`).
//!
//! - p50 is criterion's median estimate (`estimates.json`). Criterion
//!   reports no percentiles, so p99 comes from the calls each bench times one
//!   by one after criterion's run (`CALLGATE_BENCH_OUT`).
//! - The downstream server's own time is subtracted: gate overhead is
//!   `calls_call` minus `mock_alone` (the median, for p50 and p99 alike),
//!   Tier 0 latency is `execute_code` minus `passthrough`, and `Gate::check`
//!   with a 200-rule policy is `check` minus `noop`, the timing itself.
//! - The gate's budget holds for the default `[journal] durability =
//!   "process"`. `gate_overhead_fsync`, the same with `durability = "fsync"`,
//!   is reported with no budget, so a disk sync's price stays visible
//!   (decision on #122). `gate_overhead_telemetry`, the same with telemetry
//!   on, has the gate's budget (JRN-006, criterion 6), and so does
//!   `gate_check_presets`, `Gate::check` with all four presets loaded beside
//!   the 200 rules (GAT-006, criterion 9).
//! - `gate_check` and `gate_check_presets` run with no protected paths set.
//!   The same checks with the protected paths `serve` sets are reported with
//!   no budget (#801): `gate_check_protected` and
//!   `gate_check_presets_protected`. So is a call with just under 1 MiB of
//!   text whose every word holds what a path needs,
//!   `gate_check_protected_large_steps` (#814), and the long word with no
//!   protected paths, `gate_check_large`. The same call with its text one
//!   long word, many short words or short tokens between separators,
//!   `gate_check_protected_large_{long_word,short_words,separators}`, is
//!   held to p50 and p99 under 25 ms (#814).
//! - `gate_check_stopped_at_first` and `gate_check_stopped_at_second` hold
//!   what the two counts of the check for protected paths stand for: p50 and
//!   p99 under 1 ms and under 10 ms (#815). `gate_overhead_under_count`
//!   and `gate_overhead_over_count`, two calls a byte apart whose checks end
//!   just under the first count and stop at it, are reported with no budget.
//! - Timing on shared runners is noise, so CI does not run it; the box
//!   nightly does.
//!
//! `phase1.json`, schema 1:
//!
//! ```text
//! {"schema": 1, "commit": "<40 hex>", "dirty": <bool>, "at": "<YYYY-mm-ddTHH:MM:SSZ>",
//!  "machine": {"host": "...", "os": "...", "arch": "...", "cpus": <n>, "cpu": "..." | null,
//!              "load": {"start": <1-minute load>, "end": <1-minute load>} | null},
//!  "benches": [{"name": "gate_overhead" | "gate_overhead_fsync" | "tier0_latency" | "gate_check"
//!               | "label_resolution" | "gate_overhead_budgeted" | "gate_overhead_budgeted_fsync"
//!               | "gate_overhead_telemetry" | "gate_check_presets"
//!               | "gate_check_protected" | "gate_check_presets_protected"
//!               | "gate_check_large" | "gate_check_protected_large_long_word"
//!               | "gate_check_protected_large_short_words"
//!               | "gate_check_protected_large_separators"
//!               | "gate_check_protected_large_steps"
//!               | "gate_check_stopped_at_first" | "gate_check_stopped_at_second"
//!               | "gate_overhead_under_count" | "gate_overhead_over_count",
//!               "p50_ms": <ms>, "p99_ms": <ms> | null,
//!               "budget": {"p50_ms": <ms>, "p99_ms": <ms> | null} | null,
//!               "pass": <bool> | null,
//!               "measured": {"<bench>": {"median_ms": <ms>, "p99_ms": <ms>}, ...}}],
//!  "pass": <bool>}
//! ```
//!
//! An entry whose `budget` is `null` is reported only: its `pass` is `null`,
//! and the top-level `pass` leaves it out. `machine.load` is the 1-minute
//! load average when the benches start and end (`/proc/loadavg`; `null`
//! where there is none), so a reader can tell a busy box from a regression.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

/// The crate the benches live in.
const PACKAGE: &str = "callgate";

/// One number `bench-check` reports, and its budget from overview.md's
/// table, if it has one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Budget {
    /// The entry's name in `phase1.json`.
    pub name: &'static str,
    /// The criterion group (and bench target) it is measured by.
    pub group: &'static str,
    /// What is measured, minus what is subtracted.
    pub measured: &'static str,
    pub baseline: &'static str,
    /// `None`: reported only.
    pub limits: Option<Limits>,
}

/// A budget: p50, and p99 where one is set.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    pub p50_ms: f64,
    pub p99_ms: Option<f64>,
}

/// overview.md, "Performance budgets", for G7, and what is reported beside.
pub const BUDGETS: &[Budget] = &[
    Budget {
        name: "gate_overhead",
        group: "gate_overhead",
        measured: "calls_call",
        baseline: "mock_alone",
        limits: Some(Limits {
            p50_ms: 1.0,
            p99_ms: Some(5.0),
        }),
    },
    Budget {
        name: "gate_overhead_fsync",
        group: "gate_overhead",
        measured: "calls_call_fsync",
        baseline: "mock_alone",
        limits: None,
    },
    Budget {
        name: "tier0_latency",
        group: "tier0_latency",
        measured: "execute_code",
        baseline: "passthrough",
        limits: Some(Limits {
            p50_ms: 50.0,
            p99_ms: None,
        }),
    },
    // overview.md budgets only p99 (100 µs); p50 is held to the same.
    Budget {
        name: "gate_check",
        group: "gate_check",
        measured: "check",
        baseline: "noop",
        limits: Some(Limits {
            p50_ms: 0.1,
            p99_ms: Some(0.1),
        }),
    },
    // A call's labels, resolved before the gate decides (proposed on #240).
    Budget {
        name: "label_resolution",
        group: "gate_check",
        measured: "labels",
        baseline: "noop",
        limits: Some(Limits {
            p50_ms: 0.05,
            p99_ms: Some(0.05),
        }),
    },
    // A call a budget counts (GAT-007): its counters' store write, reported
    // and not budgeted, as the fsync case is (#260, finding 7d).
    Budget {
        name: "gate_overhead_budgeted",
        group: "gate_overhead",
        measured: "calls_call_budgeted",
        baseline: "mock_alone",
        limits: None,
    },
    Budget {
        name: "gate_overhead_budgeted_fsync",
        group: "gate_overhead",
        measured: "calls_call_budgeted_fsync",
        baseline: "mock_alone",
        limits: None,
    },
    // Two calls a byte apart, whose checks for protected paths end just under
    // the first count and stop at it (#815): reported only.
    Budget {
        name: "gate_overhead_under_count",
        group: "gate_overhead",
        measured: "calls_call_under_count",
        baseline: "mock_alone",
        limits: None,
    },
    Budget {
        name: "gate_overhead_over_count",
        group: "gate_overhead",
        measured: "calls_call_over_count",
        baseline: "mock_alone",
        limits: None,
    },
    // JRN-006, criterion 6: the gate's budget holds with telemetry on.
    Budget {
        name: "gate_overhead_telemetry",
        group: "gate_overhead",
        measured: "calls_call_telemetry",
        baseline: "mock_alone",
        limits: Some(Limits {
            p50_ms: 1.0,
            p99_ms: Some(5.0),
        }),
    },
    // GAT-006 criterion 9: the gate's budget holds with all four presets
    // loaded beside the 200 rules.
    Budget {
        name: "gate_check_presets",
        group: "gate_check",
        measured: "check_presets",
        baseline: "noop",
        limits: Some(Limits {
            p50_ms: 0.1,
            p99_ms: Some(0.1),
        }),
    },
    // #801: the checks above with the protected paths `serve` sets, and a
    // call with just under 1 MiB of text. The three large shapes are held to
    // 25 ms, p50 and p99 (#814, criteria 3 and 6, from a quiet run at
    // 3099ef2c: medians 8.55, 11.20 and 18.70 ms, p99 9.14, 11.48 and
    // 19.18 ms, measured locally); the others are reported only.
    Budget {
        name: "gate_check_protected",
        group: "gate_check",
        measured: "check_protected",
        baseline: "noop",
        limits: None,
    },
    Budget {
        name: "gate_check_presets_protected",
        group: "gate_check",
        measured: "check_presets_protected",
        baseline: "noop",
        limits: None,
    },
    Budget {
        name: "gate_check_large",
        group: "gate_check",
        measured: "check_large",
        baseline: "noop",
        limits: None,
    },
    Budget {
        name: "gate_check_protected_large_long_word",
        group: "gate_check",
        measured: "check_protected_large_long_word",
        baseline: "noop",
        limits: Some(Limits {
            p50_ms: 25.0,
            p99_ms: Some(25.0),
        }),
    },
    Budget {
        name: "gate_check_protected_large_short_words",
        group: "gate_check",
        measured: "check_protected_large_short_words",
        baseline: "noop",
        limits: Some(Limits {
            p50_ms: 25.0,
            p99_ms: Some(25.0),
        }),
    },
    Budget {
        name: "gate_check_protected_large_separators",
        group: "gate_check",
        measured: "check_protected_large_separators",
        baseline: "noop",
        limits: Some(Limits {
            p50_ms: 25.0,
            p99_ms: Some(25.0),
        }),
    },
    Budget {
        name: "gate_check_protected_large_steps",
        group: "gate_check",
        measured: "check_protected_large_steps",
        baseline: "noop",
        limits: None,
    },
    // #822, criterion 3: source code of this repository, with the protected
    // directory's last component and without it. Reported only.
    Budget {
        name: "gate_check_protected_source",
        group: "gate_check",
        measured: "check_protected_source",
        baseline: "noop",
        limits: None,
    },
    Budget {
        name: "gate_check_protected_source_no_name",
        group: "gate_check",
        measured: "check_protected_source_no_name",
        baseline: "noop",
        limits: None,
    },
    Budget {
        name: "gate_check_protected_large_source",
        group: "gate_check",
        measured: "check_protected_large_source",
        baseline: "noop",
        limits: None,
    },
    Budget {
        name: "gate_check_protected_large_source_no_name",
        group: "gate_check",
        measured: "check_protected_large_source_no_name",
        baseline: "noop",
        limits: None,
    },
    // #815, rule 7 in `callgate_gate::protected`: what the check's two
    // counts stand for in time, on the dearest text and setup tried: 1 ms on
    // an async thread, and 10 ms in the slot kept for shorter checks.
    Budget {
        name: "gate_check_stopped_at_first",
        group: "gate_check",
        measured: "stopped_at_first",
        baseline: "noop",
        limits: Some(Limits {
            p50_ms: 1.0,
            p99_ms: Some(1.0),
        }),
    },
    Budget {
        name: "gate_check_stopped_at_second",
        group: "gate_check",
        measured: "stopped_at_second",
        baseline: "noop",
        limits: Some(Limits {
            p50_ms: 10.0,
            p99_ms: Some(10.0),
        }),
    },
];

/// The bench targets to run, each once, in [`BUDGETS`]' order.
fn groups() -> Vec<&'static str> {
    let mut groups: Vec<&'static str> = Vec::new();
    for budget in BUDGETS {
        if !groups.contains(&budget.group) {
            groups.push(budget.group);
        }
    }
    groups
}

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
    /// `None` for a number reported only.
    pub pass: Option<bool>,
}

impl Budget {
    /// The verdict on `measured`: the baseline's median subtracted, each
    /// number below its budget. A number without a budget reports p50 and
    /// p99, and no pass.
    pub fn judge(&self, measured: &Measured) -> Verdict {
        let p50 = measured.median_ms - measured.baseline_median_ms;
        let wants_p99 = self.limits.is_none_or(|limits| limits.p99_ms.is_some());
        let p99 = wants_p99.then_some(measured.p99_ms - measured.baseline_median_ms);
        let pass = self.limits.map(|limits| {
            p50 < limits.p50_ms
                && match (p99, limits.p99_ms) {
                    (Some(p99), Some(budget)) => p99 < budget,
                    _ => true,
                }
        });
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
    for group in groups() {
        // Estimates from an earlier run must not stand in for this one's.
        let _ = fs::remove_dir_all(target.join("criterion").join(group));
    }
    cargo(
        root,
        // The worker binary ships with `callgate-cli` (#112), as the type
        // checker does (EXE-005), the schema worker's with `callgate-schema`
        // (#347): the four `serve` runs (#661).
        &[
            "build",
            "--release",
            "--locked",
            "-p",
            "callgate-cli",
            "-p",
            "callgate-schema",
            "--bin",
            "callgate-worker",
            "--bin",
            "callgate-schema-worker",
            "--bin",
            "callgate-typecheck",
        ],
        &[],
    )?;
    let load_start = load();
    let worker = target
        .join("release")
        .join(format!("callgate-worker{}", std::env::consts::EXE_SUFFIX));
    let schema_worker = target.join("release").join(format!(
        "callgate-schema-worker{}",
        std::env::consts::EXE_SUFFIX
    ));
    let typecheck = target.join("release").join(format!(
        "callgate-typecheck{}",
        std::env::consts::EXE_SUFFIX
    ));
    let mut args = vec!["bench", "--locked", "-p", PACKAGE];
    for group in groups() {
        args.extend(["--bench", group]);
    }
    cargo(
        root,
        &args,
        &[
            ("CALLGATE_WORKER", worker.as_os_str()),
            ("CALLGATE_SCHEMA_WORKER", schema_worker.as_os_str()),
            ("CALLGATE_TYPECHECK", typecheck.as_os_str()),
            ("CALLGATE_BENCH_OUT", samples.as_os_str()),
        ],
    )?;

    let load_end = load();
    let mut benches = Vec::new();
    let mut pass = true;
    println!("bench-check: G7 against overview.md's budgets");
    for budget in BUDGETS {
        let measured = measure(&target, &samples, budget)?;
        let verdict = budget.judge(&measured);
        pass &= verdict.pass.unwrap_or(true);
        println!("  {}", line(budget, &verdict));
        benches.push(entry(budget, &measured, &verdict));
    }
    let report = json!({
        "schema": 1,
        "commit": git(root, &["rev-parse", "HEAD"]),
        "dirty": git(root, &["status", "--porcelain"]).is_some_and(|s| !s.is_empty()),
        "at": now_utc(),
        "machine": machine(load_start.zip(load_end)),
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
    let state = match verdict.pass {
        Some(true) => "ok  ",
        Some(false) => "FAIL",
        None => "info",
    };
    let Some(limits) = budget.limits else {
        let mut text = format!("{state} {}: p50 {:.3} ms", budget.name, verdict.p50_ms);
        if let Some(p99) = verdict.p99_ms {
            text.push_str(&format!(", p99 {p99:.3} ms"));
        }
        return text + " (reported, no budget)";
    };
    let mut text = format!(
        "{state} {}: p50 {:.3} ms (budget < {} ms)",
        budget.name, verdict.p50_ms, limits.p50_ms
    );
    if let (Some(p99), Some(limit)) = (verdict.p99_ms, limits.p99_ms) {
        text.push_str(&format!(", p99 {p99:.3} ms (budget < {limit} ms)"));
    }
    text
}

fn entry(budget: &Budget, measured: &Measured, verdict: &Verdict) -> Value {
    json!({
        "name": budget.name,
        "p50_ms": verdict.p50_ms,
        "p99_ms": verdict.p99_ms,
        "budget": budget.limits.map(|limits| json!({"p50_ms": limits.p50_ms, "p99_ms": limits.p99_ms})),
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
            .join(budget.group)
            .join(bench)
            .join("new")
            .join("estimates.json");
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("no estimates at {}: {e}", path.display()))?;
        median_ms(&text).ok_or_else(|| format!("{} holds no median", path.display()))
    };
    let path = samples.join(format!("{}.{}.samples", budget.group, budget.measured));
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

/// The 1-minute load average, where the system reports one.
pub(crate) fn load() -> Option<f64> {
    fs::read_to_string("/proc/loadavg")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The machine the numbers are from, and its load at the start and end.
fn machine(load: Option<(f64, f64)>) -> Value {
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
        "load": load.map(|(start, end)| json!({"start": start, "end": end})),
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
        assert_eq!(within.pass, Some(true), "{within:?}");
        assert!((within.p50_ms - 0.7).abs() < 1e-9);
        assert_eq!(within.p99_ms.map(|p| (p * 10.0).round() / 10.0), Some(2.5));
        assert_eq!(
            gate.judge(&measured(1.6, 3.0)).pass,
            Some(false),
            "p50 over budget"
        );
        assert_eq!(
            gate.judge(&measured(1.2, 5.6)).pass,
            Some(false),
            "p99 over budget"
        );
        let tier0 = BUDGETS[2];
        let verdict = tier0.judge(&measured(49.0, 400.0));
        assert!(
            verdict.pass == Some(true) && verdict.p99_ms.is_none(),
            "{verdict:?}"
        );
        assert_eq!(tier0.judge(&measured(51.0, 0.0)).pass, Some(false));
        // fsync's price is reported, not judged.
        let fsync = BUDGETS[1];
        let reported = fsync.judge(&measured(10.5, 30.0));
        assert_eq!(reported.pass, None);
        assert!((reported.p50_ms - 10.0).abs() < 1e-9 && reported.p99_ms.is_some());
        assert!(line(&fsync, &reported).starts_with("info gate_overhead_fsync: p50 10.000 ms"));
        // `Gate::check` with 200 rules: p99, and p50 with it, under 100 µs;
        // `noop` takes nanoseconds.
        let check = BUDGETS[3];
        let decided = |median_ms: f64, p99_ms: f64| Measured {
            median_ms,
            baseline_median_ms: 0.000_02,
            p99_ms,
            samples: 20_000,
        };
        assert_eq!(check.judge(&decided(0.016, 0.026)).pass, Some(true));
        assert_eq!(check.judge(&decided(0.016, 0.12)).pass, Some(false));
        assert_eq!(check.judge(&decided(0.11, 0.09)).pass, Some(false));
        // Label resolution: p99, and p50 with it, under 50 µs.
        let labels = BUDGETS[4];
        assert_eq!(labels.name, "label_resolution");
        assert_eq!(labels.judge(&decided(0.01, 0.02)).pass, Some(true));
        assert_eq!(labels.judge(&decided(0.01, 0.06)).pass, Some(false));
        assert_eq!(groups(), ["gate_overhead", "tier0_latency", "gate_check"]);
    }

    #[test]
    fn gat_006_the_gate_budget_holds_with_the_presets() {
        // Criterion 9: `Gate::check` with all four presets and the 200
        // rules, held to the gate's budget, p50 and p99 under 100 µs.
        let presets = BUDGETS
            .iter()
            .find(|budget| budget.name == "gate_check_presets")
            .expect("a budget for the presets bench");
        assert_eq!(
            (presets.group, presets.measured, presets.baseline),
            ("gate_check", "check_presets", "noop")
        );
        let decided = |median_ms: f64, p99_ms: f64| Measured {
            median_ms,
            baseline_median_ms: 0.000_02,
            p99_ms,
            samples: 20_000,
        };
        assert_eq!(presets.judge(&decided(0.02, 0.09)).pass, Some(true));
        assert_eq!(presets.judge(&decided(0.02, 0.11)).pass, Some(false));
    }

    #[test]
    fn gat_003_801_the_cases_with_protected_paths_are_reported_with_no_budget() {
        // #801, criterion 4: the budgets held today are unchanged, and the
        // new cases of `gate_check` are reported only; #814's criterion 5
        // adds the text that holds what a path needs at every step, and its
        // criterion 6 holds the three large shapes to 25 ms. #822's criterion
        // 3 adds source code, reported only.
        let new: Vec<&Budget> = BUDGETS
            .iter()
            .filter(|budget| {
                budget.measured.ends_with("_protected")
                    || budget.measured.contains("_large")
                    || budget.measured.contains("_source")
            })
            .collect();
        let names: Vec<&str> = new.iter().map(|budget| budget.name).collect();
        assert_eq!(
            names,
            [
                "gate_check_protected",
                "gate_check_presets_protected",
                "gate_check_large",
                "gate_check_protected_large_long_word",
                "gate_check_protected_large_short_words",
                "gate_check_protected_large_separators",
                "gate_check_protected_large_steps",
                "gate_check_protected_source",
                "gate_check_protected_source_no_name",
                "gate_check_protected_large_source",
                "gate_check_protected_large_source_no_name",
            ]
        );
        let large = Some(Limits {
            p50_ms: 25.0,
            p99_ms: Some(25.0),
        });
        let held_large = [
            "gate_check_protected_large_long_word",
            "gate_check_protected_large_short_words",
            "gate_check_protected_large_separators",
        ];
        for budget in new {
            let limits = if held_large.contains(&budget.name) {
                large
            } else {
                None
            };
            assert_eq!(
                (budget.group, budget.baseline, budget.limits),
                ("gate_check", "noop", limits),
                "{}",
                budget.name
            );
            assert_eq!(budget.name, format!("gate_{}", budget.measured));
        }
        let held: Vec<(&str, Option<Limits>)> = BUDGETS
            .iter()
            .filter(|budget| budget.limits.is_some())
            .map(|budget| (budget.name, budget.limits))
            .collect();
        let gate = Some(Limits {
            p50_ms: 0.1,
            p99_ms: Some(0.1),
        });
        let overhead = Some(Limits {
            p50_ms: 1.0,
            p99_ms: Some(5.0),
        });
        let under = |ms| {
            Some(Limits {
                p50_ms: ms,
                p99_ms: Some(ms),
            })
        };
        assert_eq!(
            held,
            [
                ("gate_overhead", overhead),
                (
                    "tier0_latency",
                    Some(Limits {
                        p50_ms: 50.0,
                        p99_ms: None
                    })
                ),
                ("gate_check", gate),
                (
                    "label_resolution",
                    Some(Limits {
                        p50_ms: 0.05,
                        p99_ms: Some(0.05)
                    })
                ),
                ("gate_overhead_telemetry", overhead),
                ("gate_check_presets", gate),
                ("gate_check_protected_large_long_word", large),
                ("gate_check_protected_large_short_words", large),
                ("gate_check_protected_large_separators", large),
                // #815: what the two counts of the path check stand for.
                ("gate_check_stopped_at_first", under(1.0)),
                ("gate_check_stopped_at_second", under(10.0)),
            ]
        );
    }

    #[test]
    fn gat_002_814_bench_check_holds_the_three_large_shapes_to_25_ms() {
        // #814, criterion 6: the check of a call with just under 1 MiB of
        // text, with the protected paths `serve` sets, is held to criterion
        // 3's 25 ms, p50 and p99, in each of the three shapes; the text of
        // criterion 5 and the long word with no protected paths stay
        // reported only.
        let limits = |name: &str| {
            BUDGETS
                .iter()
                .find(|budget| budget.name == name)
                .map(|budget| (budget.group, budget.baseline, budget.limits))
        };
        let large = Some(Limits {
            p50_ms: 25.0,
            p99_ms: Some(25.0),
        });
        for shape in ["long_word", "short_words", "separators"] {
            assert_eq!(
                limits(&format!("gate_check_protected_large_{shape}")),
                Some(("gate_check", "noop", large)),
                "{shape}"
            );
        }
        for reported in ["gate_check_protected_large_steps", "gate_check_large"] {
            assert_eq!(
                limits(reported),
                Some(("gate_check", "noop", None)),
                "{reported}"
            );
        }
    }

    /// Row 5 of #815: the time each count of the protected-path check stands
    /// for is held, and the cases of `gate_overhead` beside it are reported.
    #[test]
    fn gat_002_815_the_counts_of_the_path_check_are_held_to_their_times() {
        let limits = |name: &str| {
            let budget = BUDGETS.iter().find(|budget| budget.name == name);
            let budget = budget.unwrap_or_else(|| panic!("no {name}"));
            (budget.measured, budget.limits)
        };
        let under = |ms| {
            Some(Limits {
                p50_ms: ms,
                p99_ms: Some(ms),
            })
        };
        for (name, wanted) in [
            (
                "gate_check_stopped_at_first",
                ("stopped_at_first", under(1.0)),
            ),
            (
                "gate_check_stopped_at_second",
                ("stopped_at_second", under(10.0)),
            ),
            (
                "gate_overhead_under_count",
                ("calls_call_under_count", None),
            ),
            ("gate_overhead_over_count", ("calls_call_over_count", None)),
        ] {
            assert_eq!(limits(name), wanted, "{name}");
        }
    }

    #[test]
    fn g7_times_are_utc() {
        let now = now_utc();
        assert_eq!(now.len(), 20, "{now}");
        assert!(now.ends_with('Z') && now.as_bytes()[10] == b'T', "{now}");
    }
}
