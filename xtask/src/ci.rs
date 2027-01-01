//! `cargo xtask ci [--base <rev>]`: the checks `.github/workflows/ci.yml`
//! runs on a pull request, run on this machine. While GitHub Actions is
//! unavailable, a pull request shows this command's report, headed by the
//! commit it ran on, as its green check.
//!
//! Each step runs the command `ci.yml` runs, with two local equivalents:
//! zizmor through `uvx` (offline unless a GitHub token is set, and without
//! the GitHub annotation format), and the changelog checks through this
//! xtask binary itself. Each step stops at its job's `timeout-minutes`, and
//! runs without the environment variables that would make it differ from CI
//! ([`changes_results`]).
//!
//! The steps that can start a worker (the tests, the bench harness and the
//! conformance suite) run with a fresh `TMPDIR` of the run's own. After
//! them, a workers' scratch directory left in it fails a check of its own
//! (EXE-003, #422); nothing is counted in the system's temporary directory.

use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime};

/// Lines of a failing step's output that the report shows.
const TAIL_LINES: usize = 40;

/// The base a pull request is checked against when `--base` is not given.
pub const DEFAULT_BASE: &str = "origin/main";

/// A base fetched longer ago than this gets a warning in the report.
const STALE_FETCH: Duration = Duration::from_secs(60 * 60);

/// One check.
struct Step {
    /// The `ci.yml` job (and step) it stands for.
    name: &'static str,
    /// What runs, as `ci.yml` writes it.
    display: String,
    /// The job's `timeout-minutes`.
    timeout: Duration,
    run: Run,
    /// Reported apart from the checks (the advisories, #343): what an
    /// upstream event may turn red is not counted with what a change is
    /// responsible for. It still fails the run when it fails.
    apart: bool,
    /// It can start a worker, so it runs with the run's own `TMPDIR`, where
    /// nothing of callgate's may be left after the steps (EXE-003, #422).
    own_tmpdir: bool,
}

enum Run {
    /// A command, in the workspace root or a directory below it.
    Command {
        program: String,
        args: Vec<String>,
        dir: Option<&'static str>,
        /// Variables to set; `<target>` in a value is the cargo target
        /// directory (`CARGO_TARGET_DIR`, else `target/` in the root).
        env: Vec<(&'static str, &'static str)>,
    },
    /// `ci.yml`'s shell check that no pending snapshot is committed.
    NoPendingSnapshots,
}

/// How a step ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Passed,
    Failed,
    TimedOut,
}

const fn minutes(n: u64) -> Duration {
    Duration::from_secs(n * 60)
}

/// The checks, in `ci.yml`'s job order, each with its job's timeout. `base`
/// and `head` are the revisions the DCO and changelog checks compare;
/// `xtask` runs this binary.
fn steps(base: &str, head: &str, xtask: &str, bench: bool, zizmor_online: bool) -> Vec<Step> {
    let command =
        |name, timeout, program: &str, args: &[&str], dir, env: &[(&'static str, &'static str)]| {
            let display = std::iter::once(program)
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            Step {
                name,
                display,
                timeout,
                run: Run::Command {
                    program: program.to_owned(),
                    args: args.iter().map(|a| (*a).to_owned()).collect(),
                    dir,
                    env: env.to_vec(),
                },
                apart: false,
                own_tmpdir: false,
            }
        };
    // The changelog checks run this binary, shown as `cargo xtask`.
    let xtask_step = |name, args: &[&str]| {
        let mut step = command(name, minutes(15), xtask, args, None, &[]);
        step.display = format!("cargo xtask {}", args.join(" "));
        step
    };
    let mut steps = vec![
        Step {
            name: "test: no pending snapshots committed",
            display: "git ls-files '*.snap.new' '*.pending-snap'".into(),
            // The build job's, where ci.yml runs it (#534).
            timeout: minutes(60),
            run: Run::NoPendingSnapshots,
            apart: false,
            own_tmpdir: false,
        },
        command(
            "fmt",
            minutes(10),
            "cargo",
            &["fmt", "--all", "--check"],
            None,
            &[],
        ),
        command(
            "clippy",
            minutes(40),
            "cargo",
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
            None,
            &[],
        ),
        command(
            "clippy: a JoinError is shown only through join_error_text",
            minutes(40),
            "cargo",
            &["xtask", "join-errors"],
            None,
            &[],
        ),
        command(
            "clippy: every parser of untrusted input has a fuzz target",
            minutes(40),
            "cargo",
            &["xtask", "check-fuzz"],
            None,
            &[],
        ),
        command(
            "clippy: the catalog's search has not lost recall",
            minutes(40),
            "cargo",
            &["xtask", "search-eval", "--check"],
            None,
            &[],
        ),
        // `cargo fuzz build` resolves fuzz/Cargo.lock again when it no
        // longer matches the manifests: a stale lock fails here first.
        command(
            "fuzz build: fuzz/Cargo.lock is current",
            minutes(40),
            "cargo",
            &[
                "tree",
                "--locked",
                "--manifest-path",
                "fuzz/Cargo.toml",
                "--depth",
                "0",
            ],
            None,
            &[],
        ),
        // The nightly and cargo-fuzz are the box's (RUNNER_SETUP).
        command(
            "fuzz build: every fuzz target builds",
            minutes(40),
            "cargo",
            &["+nightly-2026-10-31", "fuzz", "build"],
            None,
            &[],
        ),
        // Each target once over its own seeds, one line a target (H11 of the
        // Phase 2 gate, 8182336143 on #744).
        command(
            "fuzz build: every fuzz target runs once over its seeds",
            minutes(40),
            "scripts/fuzz-seeds.sh",
            &["nightly-2026-10-31"],
            None,
            &[],
        ),
        // `CI` makes insta behave as on CI (it never writes snapshot files);
        // `RUST_BACKTRACE` is set as `ci.yml` sets it. Its tests, doctests
        // among them, start workers (EXE-003, #422). On GitHub's runners the
        // Linux pass and the macOS jobs run these in shards (SPLIT_ONLY,
        // #534 and #842); here they run in this one command, under the 60
        // minutes the one macOS job had.
        {
            let mut step = command(
                "test: tests, doctests and snapshots",
                minutes(60),
                "cargo",
                &[
                    "insta",
                    "test",
                    "--workspace",
                    "--test-runner",
                    "nextest",
                    "--check",
                    "--unreferenced=reject",
                ],
                None,
                &[
                    ("NEXTEST_PROFILE", "ci"),
                    ("CI", "true"),
                    ("RUST_BACKTRACE", "1"),
                ],
            );
            step.own_tmpdir = true;
            step
        },
        // The build job's run of the official MCP conformance suite (#738):
        // `callgate serve` in front of the reference server, on both
        // revisions. Needs Node and npm on the PATH; it builds the binaries
        // it starts. `serve` starts the schema worker and the type checker
        // (#661), so the step runs with the run's own TMPDIR (EXE-003), which
        // the xtask hands on to callgate.
        {
            let mut step = command(
                "build: the official MCP conformance suite on both revisions",
                minutes(60),
                "cargo",
                &["xtask", "mcp-conformance"],
                None,
                &[],
            );
            step.own_tmpdir = true;
            step
        },
        // Advisories are their own job (#343).
        command(
            "cargo-deny",
            minutes(20),
            "cargo",
            &["deny", "--locked", "check", "bans", "licenses", "sources"],
            None,
            &[],
        ),
        command(
            "cargo-deny: the worker's dependency allowlist",
            minutes(20),
            "cargo",
            &["xtask", "worker-deps"],
            None,
            &[],
        ),
        command(
            "cargo-deny: the type checker's dependency allowlist",
            minutes(20),
            "cargo",
            &["xtask", "typecheck-deps"],
            None,
            &[],
        ),
        command(
            "cargo-deny: no jsonschema outside the schema worker",
            minutes(20),
            "cargo",
            &["xtask", "schema-deps"],
            None,
            &[],
        ),
        // #451: needs cargo-about 0.9.3 on the PATH (RUNNER_SETUP installs it
        // on a runner).
        command(
            "cargo-deny: THIRD-PARTY-NOTICES is current",
            minutes(20),
            "cargo",
            &["xtask", "package", "notices", "--check"],
            None,
            &[],
        ),
    ];
    // #343: a finding fails only when the change from `base` touches
    // dependencies; reported apart from the checks.
    let mut advisories = command(
        "advisories",
        minutes(10),
        xtask,
        &["advisories", "--base", base],
        None,
        &[],
    );
    advisories.display = format!("cargo xtask advisories --base {base}");
    advisories.apart = true;
    steps.push(advisories);
    if bench {
        // The build job's: what the tests and the harness tests start (#534).
        steps.push(command(
            "build: the binaries the tests start",
            minutes(60),
            "cargo",
            &[
                "build",
                "--locked",
                "-p",
                "callgate-cli",
                "-p",
                "callgate-schema",
                "-p",
                "callgate-testkit",
                "--bin",
                "callgate",
                "--bin",
                "callgate-worker",
                "--bin",
                "callgate-schema-worker",
                "--bin",
                "callgate-typecheck",
                "--bin",
                "mock-mcp-server",
                "--bin",
                "fake-worker",
                "--bin",
                "outside-group",
                "--bin",
                "refuse-sockets",
            ],
            None,
            &[],
        ));
        // The real-run tests start `callgate serve` (EXE-003, #422). The
        // script runs the tests not marked `serial` on several workers, then
        // the `serial` ones on one (#532). ci.yml's bench and bench-serial
        // jobs each run one part, on shards (#534); here each part runs
        // whole, in the same order.
        for (name, part) in [
            ("bench: harness tests on workers", "workers"),
            ("bench serial: the serial harness tests", "serial"),
        ] {
            let mut harness = command(
                name,
                minutes(45),
                "bash",
                &[".github/scripts/bench-harness-tests.sh"],
                None,
                // The callgate the real-run tests drive (#142).
                &[
                    ("CALLGATE_BIN", "<target>/debug/callgate"),
                    ("CALLGATE_BENCH_PART", part),
                ],
            );
            harness.own_tmpdir = true;
            steps.push(harness);
        }
        steps.push(command(
            "conformance: lint the harness",
            minutes(30),
            "uvx",
            &["ruff@0.14.0", "check", "bench"],
            None,
            &[],
        ));
        // The protected-path differential (GAT-002, the ruling on #309).
        // The cases and seed are written out, as ci.yml writes them.
        let mut differential = xtask_step(
            "protected-path differential",
            &["protected-diff", "--cases", "100000", "--seed", "309"],
        );
        differential.timeout = minutes(30);
        steps.push(differential);
    }
    // The harness conformance suite (BEN-005, #236). Its self-tests can
    // start callgate (EXE-003, #422).
    let mut conformance = command(
        "conformance: suite self-tests",
        minutes(30),
        "uv",
        &["run", "--locked", "pytest", "-q"],
        Some("conformance"),
        // The callgate its real-binary tests drive, as the bench step's
        // (the architect's read of #585): without it they skip.
        &[("CALLGATE_BIN", "<target>/debug/callgate")],
    );
    conformance.own_tmpdir = true;
    steps.push(conformance);
    steps.push(command(
        "conformance: lint the suite",
        minutes(30),
        "uvx",
        &["ruff@0.14.0", "check", "conformance"],
        None,
        &[],
    ));
    let mut zizmor = vec!["zizmor==1.31.1", ".github/"];
    if !zizmor_online {
        zizmor.push("--offline");
    }
    steps.push(command("zizmor", minutes(10), "uvx", &zizmor, None, &[]));
    steps.push(command(
        "dco: lint the DCO check",
        minutes(5),
        "shellcheck",
        &[".github/scripts/*.sh"],
        None,
        &[],
    ));
    steps.push(command(
        "dco: test the DCO check",
        minutes(5),
        ".github/scripts/dco-check.test.sh",
        &[],
        None,
        &[],
    ));
    // The dev box's nightly scripts (#86), in the same job.
    steps.push(command(
        "dco: lint the box scripts",
        minutes(5),
        "shellcheck",
        &["scripts/*.sh", "packaging/install.sh"],
        None,
        &[],
    ));
    steps.push(command(
        "dco: test the box nightly's run side",
        minutes(5),
        "scripts/box-nightly.test.sh",
        &[],
        None,
        &[],
    ));
    steps.push(command(
        "dco: test the hosted nightly's quiet fuzz run",
        minutes(5),
        "scripts/hosted-fuzz.test.sh",
        &[],
        None,
        &[],
    ));
    steps.push(command(
        "dco: test the pass's run of every fuzz target over its seeds",
        minutes(5),
        "scripts/fuzz-seeds.test.sh",
        &[],
        None,
        &[],
    ));
    steps.push(command(
        "dco: test the box nightly's reporter",
        minutes(5),
        "python3",
        &["-I", "scripts/box-nightly-report.test.py"],
        None,
        &[],
    ));
    steps.push(command(
        "dco: test the Phase 1 gate run",
        minutes(5),
        "scripts/phase1-gate.test.sh",
        &[],
        None,
        &[],
    ));
    steps.push(command(
        "dco: test the Phase 2 gate run",
        minutes(5),
        "scripts/phase2-gate.test.sh",
        &[],
        None,
        &[],
    ));
    steps.push(command(
        "dco: test the macOS check",
        minutes(5),
        "scripts/check-macos.test.sh",
        &[],
        None,
        &[],
    ));
    steps.push(command(
        "dco: every commit has a matching Signed-off-by",
        minutes(5),
        ".github/scripts/dco-check.sh",
        &[base, head],
        None,
        &[],
    ));
    steps.push(xtask_step(
        "changelog: every fragment is well formed",
        &["changelog", "--check"],
    ));
    steps.push(xtask_step(
        "changelog: a change to crates/ adds a fragment",
        &["changelog", "--check", "--base", base],
    ));
    // DX-003 (#693): needs mdBook 0.5.4 on the PATH (site/README.md).
    steps.push(xtask_step(
        "site: build the documentation site",
        &["site", "build"],
    ));
    steps.push(xtask_step("site: check the built site", &["site", "check"]));
    steps
}

/// The steps that run on Linux only, each with the reason (#747). Every
/// other step runs on every system, so a script that macOS's own bash (3.2)
/// or its tools cannot run is a fault to fix, not a line to add here, unless
/// the script itself is for Linux.
const LINUX_ONLY: &[(&str, &str)] = &[
    (
        "scripts/box-nightly.test.sh",
        "the script is the Linux dev box's, with its flock and GNU timeout",
    ),
    (
        "scripts/phase1-gate.test.sh",
        "the script runs the part of the gate that is made on Linux",
    ),
    (
        "scripts/phase2-gate.test.sh",
        "the script refuses every other system",
    ),
];

/// The steps to run on `system` (`std::env::consts::OS`), and one line for
/// each step left out there.
fn for_system(steps: Vec<Step>, system: &str) -> (Vec<Step>, Vec<String>) {
    let mut left_out = Vec::new();
    let kept = steps
        .into_iter()
        .filter(|step| {
            let reason = LINUX_ONLY
                .iter()
                .find(|(display, _)| system != "linux" && *display == step.display);
            if let Some((_, reason)) = reason {
                left_out.push(format!(
                    "skip {}: {} runs on Linux only: {reason}",
                    step.name, step.display
                ));
            }
            reason.is_none()
        })
        .collect();
    (kept, left_out)
}

/// Whether an environment variable changes what a check does in a way CI
/// would not: insta's and nextest's settings (the test step sets the nextest
/// profile itself), callgate's own (the test kit reads them), and extra
/// compiler flags (`--cap-lints` would hide clippy's warnings).
fn changes_results(name: &str) -> bool {
    ["INSTA_", "NEXTEST_", "CALLGATE_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || matches!(
            name,
            "RUSTFLAGS"
                | "RUSTDOCFLAGS"
                | "CARGO_BUILD_RUSTFLAGS"
                | "CARGO_BUILD_RUSTDOCFLAGS"
                | "CARGO_ENCODED_RUSTFLAGS"
                | "CARGO_ENCODED_RUSTDOCFLAGS"
        )
        || (name.starts_with("CARGO_TARGET_") && name.ends_with("_RUSTFLAGS"))
}

/// `cargo xtask ci [--base <rev>]`.
pub fn run(root: &Path, base: &str) -> ExitCode {
    let Some(base_sha) = git(
        root,
        &["rev-parse", "--verify", &format!("{base}^{{commit}}")],
    ) else {
        eprintln!("error: `{base}` is not a revision (fetch it first: `git fetch origin`)");
        return ExitCode::from(2);
    };
    let head = git(root, &["rev-parse", "HEAD"]).unwrap_or_else(|| "HEAD".into());
    // Untracked files count: cargo finds a new test file or a changelog
    // fragment without it being committed.
    let dirty = git(root, &["status", "--porcelain"]).is_some_and(|status| !status.is_empty());
    let xtask = std::env::current_exe()
        .map(|exe| exe.display().to_string())
        .unwrap_or_else(|_| "cargo xtask".into());
    let zizmor_online =
        std::env::var_os("GH_TOKEN").is_some() || std::env::var_os("GITHUB_TOKEN").is_some();
    let steps = steps(
        &base_sha,
        &head,
        &xtask,
        root.join("bench/uv.lock").is_file(),
        zizmor_online,
    );
    let (steps, left_out) = for_system(steps, std::env::consts::OS);
    let mut removed: Vec<String> = std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter(|name| changes_results(name))
        .collect();
    removed.sort();
    let logs = root.join("target/xtask-ci");
    if let Err(error) = std::fs::create_dir_all(&logs) {
        eprintln!("error: cannot create {}: {error}", logs.display());
        return ExitCode::FAILURE;
    }
    let tmpdir = match fresh_tmpdir() {
        Ok(dir) => dir,
        Err(error) => {
            eprintln!("error: cannot create the steps' TMPDIR: {error}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "cargo xtask ci at {head}{}",
        if dirty {
            " (UNCOMMITTED CHANGES: this report does not stand for the commit)"
        } else {
            " (clean tree)"
        }
    );
    println!("base {base} = {base_sha}{}", base_age(root, &base_sha));
    if let Some(rustc) = stdout(Command::new("rustc").arg("--version").current_dir(root)) {
        println!("{rustc}");
    }
    if removed.is_empty() {
        println!("environment: nothing that changes the checks");
    } else {
        println!(
            "environment: removed {}, as CI does not set them",
            removed.join(", ")
        );
    }
    for line in &left_out {
        println!("{line}");
    }
    let started = Instant::now();
    let mut failed = Vec::new();
    // The advisories' own verdict, reported apart (#343).
    let mut apart = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        let began = Instant::now();
        let log = logs.join(format!("{:02}.log", index + 1));
        let (outcome, output) = execute(root, step, &removed, &log, &tmpdir);
        let seconds = began.elapsed().as_secs_f64();
        let verdict = match outcome {
            Outcome::Passed => "ok  ".to_owned(),
            Outcome::Failed => "FAIL".to_owned(),
            Outcome::TimedOut => {
                format!("FAIL (timed out after {} min)", step.timeout.as_secs() / 60)
            }
        };
        println!("{verdict} {} ({seconds:.1} s): {}", step.name, step.display);
        // nextest's count of tests run, passed and skipped.
        for line in output
            .lines()
            .filter(|l| l.trim_start().starts_with("Summary ["))
        {
            println!("       {}", line.trim());
        }
        if step.apart {
            // Its findings, and whether the change touches dependencies.
            for line in output
                .lines()
                .filter(|l| l.starts_with("advisories: ") || l.starts_with("warning: "))
            {
                apart.push(format!("{} {line}", step.name));
            }
        }
        if outcome != Outcome::Passed {
            for line in tail(&output, TAIL_LINES) {
                println!("       {line}");
            }
            failed.push(step.name);
        }
    }
    // Counted once the steps that start workers have all run.
    let (outcome, left) = check_scratch(&tmpdir);
    if outcome == Outcome::Passed {
        println!("ok   {SCRATCH_CHECK}: {}", tmpdir.display());
    } else {
        println!("FAIL {SCRATCH_CHECK}: {left}");
        failed.push(SCRATCH_CHECK);
    }
    let total = started.elapsed().as_secs_f64();
    println!("full output of each step: {}", logs.display());
    let counted = steps.iter().filter(|step| !step.apart).count() + 1;
    let failed_counted = steps
        .iter()
        .filter(|step| !step.apart && failed.contains(&step.name))
        .count()
        + usize::from(failed.contains(&SCRATCH_CHECK));
    let failed_apart = failed.len() - failed_counted;
    for line in &apart {
        println!("apart from the checks: {line}");
    }
    if failed.is_empty() {
        println!("all {counted} checks passed in {total:.0} s");
        if dirty {
            println!("but the tree has uncommitted changes: commit them and run again");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    } else {
        println!(
            "{failed_counted} of {counted} checks failed{} in {total:.0} s: {}",
            if failed_apart > 0 {
                ", and the advisories,"
            } else {
                ""
            },
            failed.join(", ")
        );
        ExitCode::FAILURE
    }
}

/// When the base was committed and last fetched, so an old `origin/main`
/// shows in the report.
fn base_age(root: &Path, base_sha: &str) -> String {
    let committed = git(root, &["show", "-s", "--format=%cI", base_sha]).unwrap_or_default();
    let fetched = git(root, &["rev-parse", "--git-path", "FETCH_HEAD"])
        .map(|path| root.join(path))
        .and_then(|path| std::fs::metadata(path).ok()?.modified().ok())
        .and_then(|time| SystemTime::now().duration_since(time).ok());
    let fetched = match fetched {
        Some(age) if age > STALE_FETCH => format!(
            "; fetched {} ago, run `git fetch origin` for a current base",
            describe(age)
        ),
        Some(age) => format!("; fetched {} ago", describe(age)),
        None => "; never fetched".to_owned(),
    };
    format!(" (committed {committed}{fetched})")
}

/// `age` in whole minutes, or hours past two hours.
fn describe(age: Duration) -> String {
    let minutes = age.as_secs() / 60;
    if minutes < 120 {
        format!("{minutes} min")
    } else {
        format!("{} h", minutes / 60)
    }
}

/// Runs `step` for at most its timeout, without the `removed` variables, its
/// output going to `log`; how it ended, and the output (stdout and stderr, as
/// they were written).
fn execute(
    root: &Path,
    step: &Step,
    removed: &[String],
    log: &Path,
    tmpdir: &Path,
) -> (Outcome, String) {
    let (program, args, dir, env) = match &step.run {
        Run::NoPendingSnapshots => {
            return match git(root, &["ls-files", "*.snap.new", "*.pending-snap"]) {
                Some(pending) if pending.is_empty() => (Outcome::Passed, String::new()),
                Some(pending) => (
                    Outcome::Failed,
                    format!(
                        "pending snapshots are committed; review them with `cargo insta review`:\n{pending}"
                    ),
                ),
                None => (Outcome::Failed, "cannot run git ls-files".into()),
            };
        }
        Run::Command {
            program,
            args,
            dir,
            env,
        } => (program, args, dir, env),
    };
    let mut command = Command::new(program);
    command
        .args(expand(root, args))
        .current_dir(dir.map_or_else(|| root.to_path_buf(), |dir| root.join(dir)));
    for name in removed {
        command.env_remove(name);
    }
    // A relative CARGO_TARGET_DIR is cargo's, from the root.
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| root.join("target"), |dir| root.join(dir));
    command.envs(env.iter().map(|(name, value)| {
        (
            *name,
            value.replace("<target>", &target.display().to_string()),
        )
    }));
    if step.own_tmpdir {
        command.env("TMPDIR", tmpdir);
    }
    match run_bounded(&mut command, step.timeout, log) {
        Ok((outcome, output)) => (outcome, output),
        Err(error) => (Outcome::Failed, format!("cannot run `{program}`: {error}")),
    }
}

/// The check after the steps that start workers (EXE-003, #422).
const SCRATCH_CHECK: &str = "test: no workers' scratch directory left in the steps' TMPDIR";

/// The names callgate gives what it makes under a scratch root: a process's
/// home and, before EXE-003's homes, a worker's directory (#422).
const SCRATCH_PREFIXES: [&str; 2] = ["callgate-serve-", "callgate-worker-"];

/// The run's own `TMPDIR` for the steps that can start a worker: a fresh,
/// owner-only directory under the system's temporary directory, so that
/// what is counted in it is the run's alone, whatever other processes do
/// in the system's.
fn fresh_tmpdir() -> std::io::Result<PathBuf> {
    let base = std::env::temp_dir();
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    for attempt in 0..16 {
        let dir = base.join(format!(
            "xtask-ci-{}-{nanos:09}-{attempt}",
            std::process::id()
        ));
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::other(format!(
        "every name tried under {} is taken",
        base.display()
    )))
}

/// The entries directly under `dir` named as callgate's scratch directories.
fn scratch_entries(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            SCRATCH_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
        })
        .collect()
}

/// The check on the steps' `TMPDIR` once they have run: nothing of
/// callgate's may be left directly in it. When nothing is, the directory
/// is removed; when something is, it fails naming them, and the directory
/// is kept to look at.
fn check_scratch(dir: &Path) -> (Outcome, String) {
    let left = scratch_entries(dir);
    if left.is_empty() {
        let _ = std::fs::remove_dir_all(dir);
        return (Outcome::Passed, String::new());
    }
    let shown: Vec<&str> = left.iter().map(String::as_str).take(20).collect();
    let more = left.len() - shown.len();
    (
        Outcome::Failed,
        format!(
            "{} left in {} (kept): {}{}",
            left.len(),
            dir.display(),
            shown.join(", "),
            if more > 0 {
                format!(", and {more} more")
            } else {
                String::new()
            }
        ),
    )
}

/// Runs `command` with its output in `log`, stopping it and every process
/// it started once `timeout` has passed.
fn run_bounded(
    command: &mut Command,
    timeout: Duration,
    log: &Path,
) -> std::io::Result<(Outcome, String)> {
    let file = File::create(log)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file)
        .spawn()?;
    let deadline = Instant::now() + timeout;
    let outcome = loop {
        if let Some(status) = child.try_wait()? {
            break if status.success() {
                Outcome::Passed
            } else {
                Outcome::Failed
            };
        }
        if Instant::now() >= deadline {
            kill_tree(child.id());
            let _ = child.kill();
            let _ = child.wait();
            break Outcome::TimedOut;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = String::from_utf8_lossy(&std::fs::read(log)?).into_owned();
    Ok((outcome, output))
}

/// Stops `pid` and its descendants, then kills them all. Each process is
/// stopped before its children are listed, so none can start another
/// process in between.
#[cfg(unix)]
fn kill_tree(pid: u32) {
    let mut tree = vec![pid];
    let mut next = 0;
    while next < tree.len() {
        let parent = tree[next].to_string();
        let _ = Command::new("kill").args(["-STOP", &parent]).status();
        if let Some(children) = stdout(Command::new("pgrep").args(["-P", &parent])) {
            tree.extend(
                children
                    .lines()
                    .filter_map(|line| line.trim().parse::<u32>().ok()),
            );
        }
        next += 1;
    }
    let _ = Command::new("kill")
        .arg("-KILL")
        .args(tree.iter().map(u32::to_string))
        .status();
}

/// Elsewhere only the step's own process is killed.
#[cfg(not(unix))]
fn kill_tree(_pid: u32) {}

/// `args` with a `<dir>/*.sh` pattern expanded to the files it matches, as
/// the shell in `ci.yml` does; other arguments as they are.
fn expand(root: &Path, args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for arg in args {
        let Some(dir) = arg.strip_suffix("/*.sh") else {
            out.push(arg.clone());
            continue;
        };
        let mut matches: Vec<String> = std::fs::read_dir(root.join(dir))
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".sh"))
            .map(|name| format!("{dir}/{name}"))
            .collect();
        matches.sort();
        out.extend(matches);
    }
    out
}

/// The trimmed stdout of `git args` in `root`, or `None` when it fails.
fn git(root: &Path, args: &[&str]) -> Option<String> {
    stdout(Command::new("git").arg("-C").arg(root).args(args))
}

/// The trimmed stdout of `command`, or `None` when it fails.
fn stdout(command: &mut Command) -> Option<String> {
    let output = command.output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// The last `n` lines of `text`.
fn tail(text: &str, n: usize) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ci.yml` commands that only set up a GitHub runner; this machine has
    /// what they install (`rust-toolchain.toml` picks the toolchain).
    /// Commands of ci.yml that only split the pass over GitHub's runners
    /// (#534): the build job's archive, its doctests, its run of the
    /// compile-fail tests and the binaries it hands on, a shard's run of the
    /// archive, and the gate's checks across shards. The macOS jobs split
    /// the suite with the same commands, and build only what the archive
    /// carries (#842). `cargo xtask ci` runs the same tests in one process, with
    /// `cargo insta test` (doctests and the unreferenced check included).
    const SPLIT_ONLY: &[&str] = &[
        "cargo nextest archive --workspace --locked --profile ci --archive-file nextest-archive.tar.zst",
        "cargo test --doc --workspace --locked",
        "tar -cf callgate-binaries.tar -C target/debug callgate callgate-worker callgate-schema-worker callgate-typecheck",
        "cargo build --locked -p callgate-cli -p callgate-schema -p callgate-testkit --bin callgate-worker --bin callgate-schema-worker --bin callgate-typecheck --bin mock-mcp-server --bin fake-worker --bin outside-group --bin refuse-sockets",
        "python3 -I .github/scripts/nextest-shard-config.py .config/nextest.toml \"$RUNNER_TEMP/nextest-shard.toml\"",
        "cargo-nextest nextest run --archive-file nextest-archive.tar.zst --workspace-remap . --extract-to . --extract-overwrite --config-file \"$RUNNER_TEMP/nextest-shard.toml\" --profile ci --partition \"hash:$SHARD\" -E \"not ($COMPILE_FAIL_TESTS)\"",
        "cargo nextest run --workspace --locked --config-file \"$RUNNER_TEMP/nextest-shard.toml\" --profile ci -E \"$COMPILE_FAIL_TESTS\"",
        "touch \"$RUNNER_TEMP/insta-references\"",
        "mkdir -p target/debug && tar -xf callgate-binaries.tar -C target/debug",
        "python3 -I .github/scripts/insta-unreferenced.py . insta-references/*/insta-references",
        "jq -e 'to_entries | all(.[]; .value.result == \"success\" or (.key == \"dco\" and .value.result == \"skipped\"))' <<< \"$NEEDS\"",
    ];

    /// Steps of `cargo xtask ci` that no one command of ci.yml runs, since
    /// ci.yml runs them split over jobs with SPLIT_ONLY's commands: the Rust
    /// suite, on Linux since #534 and on macOS since #842.
    const RUN_SPLIT: &[&str] =
        &["cargo insta test --workspace --test-runner nextest --check --unreferenced=reject"];

    /// Commands of the jobs that run after `pass`, on pushes to main and on
    /// a dispatch, that `cargo xtask ci` does not run: the release-depth
    /// tests (#567), a release build that the nightly runs on its own.
    const AFTER_THE_PASS: &[&str] =
        &["cargo nextest run --release --locked --profile release-depth"];

    const RUNNER_SETUP: &[&str] = &[
        // Each Linux job's measure of its own disk use (#534, criterion 7).
        "bash .github/scripts/disk-use.sh start",
        "bash .github/scripts/disk-use.sh report",
        // On a pull request, the merge's first parent as the base of
        // `changelog` and `advisories` (#625); locally the caller gives it.
        "echo \"BASE_SHA=$(git rev-parse --verify 'HEAD^1')\" >> \"$GITHUB_ENV\"",
        "rustup toolchain install",
        "rustup toolchain install nightly-2026-10-31 --profile minimal",
        "cargo +nightly-2026-10-31 install --locked cargo-fuzz@0.13.2",
        "cargo install --locked cargo-about --version 0.9.3 --features cli",
        "cargo fetch --locked",
    ];

    /// The shell block of `ci.yml`'s pending-snapshot step, which
    /// `Run::NoPendingSnapshots` stands for. A change to it fails the drift
    /// test until the xtask follows.
    const PENDING_SNAPSHOT_BLOCK: &str = r#"pending=$(git ls-files '*.snap.new' '*.pending-snap')
if [ -n "$pending" ]; then
echo "::error::pending snapshots are committed; review them with 'cargo insta review':"
echo "$pending"
exit 1
fi"#;

    /// A command a `ci.yml` step runs, with its job and the job's timeout.
    #[derive(Debug)]
    struct CiCommand {
        job: String,
        timeout: Duration,
        command: String,
    }

    /// Every command the jobs of `ci.yml` run: one-line `run:` values, and
    /// each line of a `run: |` block (the pending-snapshot block as one
    /// command). The event's revisions read `<base>` and `<head>`.
    fn ci_yml_commands() -> Vec<CiCommand> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/ci.yml");
        parse_ci_yml(&std::fs::read_to_string(path).expect("read ci.yml"))
    }

    /// The commands of `text`, a `ci.yml`, that run on the Linux pull-request
    /// checks: a step whose `if:` limits it to another `runner.os` (the macOS
    /// real-keychain step, for example) is left out.
    fn parse_ci_yml(text: &str) -> Vec<CiCommand> {
        parse_ci_yml_steps(text, |condition| {
            condition.is_none_or(|condition| condition.contains("'Linux'"))
        })
    }

    /// The commands of the steps of `text` whose `if:` on `runner.os`
    /// `keep` takes; it is given `None` for a step without one.
    fn parse_ci_yml_steps(text: &str, keep: impl Fn(Option<&str>) -> bool) -> Vec<CiCommand> {
        let mut commands = Vec::new();
        let mut in_jobs = false;
        let mut job = String::new();
        // GitHub's default when a job sets none.
        let mut timeout = minutes(360);
        let mut step = 0;
        let mut on_os = std::collections::BTreeMap::new();
        let mut block: Option<(usize, Vec<String>)> = None;
        let mut push = |job: &str, timeout, step, lines: Vec<String>| {
            let lines: Vec<String> = lines.into_iter().filter(|l| !l.is_empty()).collect();
            let commands_of_block = if lines.join("\n") == PENDING_SNAPSHOT_BLOCK {
                vec!["git ls-files '*.snap.new' '*.pending-snap'".to_owned()]
            } else {
                lines
            };
            for command in commands_of_block {
                commands.push((
                    step,
                    CiCommand {
                        job: job.to_owned(),
                        timeout,
                        command: command
                            .replace("\"$BASE_SHA\"", "<base>")
                            .replace("\"$HEAD_SHA\"", "<head>"),
                    },
                ));
            }
        };
        for line in text.lines() {
            let indent = line.len() - line.trim_start().len();
            let trimmed = line.trim();
            if let Some((block_indent, lines)) = &mut block {
                if trimmed.is_empty() || indent > *block_indent {
                    lines.push(trimmed.to_owned());
                    continue;
                }
                let (_, lines) = block.take().expect("in a block");
                push(&job, timeout, step, lines);
            }
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if indent == 0 {
                in_jobs = trimmed == "jobs:";
                continue;
            }
            if !in_jobs {
                continue;
            }
            // A step is a list item under a job's `steps:`.
            if indent >= 6 && trimmed.starts_with("- ") {
                step += 1;
            }
            let key = trimmed.strip_prefix("- ").unwrap_or(trimmed);
            if indent >= 6
                && let Some(condition) = key.strip_prefix("if:")
                && condition.contains("runner.os")
            {
                on_os.insert(step, condition.to_owned());
            }
            if indent == 2 && trimmed.ends_with(':') {
                job = trimmed.trim_end_matches(':').to_owned();
                timeout = minutes(360);
            } else if let (4, Some(value)) = (indent, trimmed.strip_prefix("timeout-minutes:")) {
                timeout = minutes(value.trim().parse().expect("timeout-minutes is a number"));
            } else if let Some(value) = key.strip_prefix("run:") {
                let value = value.trim();
                if value == "|" {
                    block = Some((indent, Vec::new()));
                } else {
                    push(&job, timeout, step, vec![value.to_owned()]);
                }
            }
        }
        if let Some((_, lines)) = block {
            push(&job, timeout, step, lines);
        }
        commands
            .into_iter()
            .filter(|(step, _)| keep(on_os.get(step).map(String::as_str)))
            .map(|(_, command)| command)
            .collect()
    }

    #[test]
    fn steps_for_another_runner_os_are_left_out() {
        let text = "\
jobs:
  test:
    timeout-minutes: 30
    if: github.event_name != 'pull_request' || !github.event.pull_request.draft
    steps:
      - run: cargo fmt --all --check
      - name: macOS only
        if: runner.os == 'macOS'
        run: cargo nextest run --run-ignored only
      - if: runner.os == 'Linux'
        run: cargo deny --locked check
      - name: after a run before its if
        run: |
          windows-only-tool
        if: runner.os == 'Windows'
";
        let commands: Vec<String> = parse_ci_yml(text).into_iter().map(|c| c.command).collect();
        assert_eq!(
            commands,
            ["cargo fmt --all --check", "cargo deny --locked check"]
        );
    }

    /// #747, criterion 2: a step that cannot run on macOS is on a list, with
    /// its reason, and said in one line; every other step runs everywhere.
    #[test]
    fn ci_747_a_step_for_linux_only_is_named_with_its_reason() {
        let every = || steps("<base>", "<head>", "xtask", true, true);
        let (kept, left_out) = for_system(every(), "macos");
        assert_eq!(
            left_out,
            [
                "skip dco: test the box nightly's run side: scripts/box-nightly.test.sh runs on \
                 Linux only: the script is the Linux dev box's, with its flock and GNU timeout",
                "skip dco: test the Phase 1 gate run: scripts/phase1-gate.test.sh runs on Linux \
                 only: the script runs the part of the gate that is made on Linux",
                "skip dco: test the Phase 2 gate run: scripts/phase2-gate.test.sh runs on Linux \
                 only: the script refuses every other system",
            ]
        );
        let names = |steps: &[Step]| steps.iter().map(|s| s.name).collect::<Vec<_>>();
        let expected: Vec<&str> = names(&every())
            .into_iter()
            .filter(|name| {
                !left_out
                    .iter()
                    .any(|line| line.contains(&format!(" {name}: ")))
            })
            .collect();
        assert_eq!(names(&kept), expected);
        assert_eq!(kept.len() + 3, every().len());

        let (kept, left_out) = for_system(every(), "linux");
        assert!(left_out.is_empty(), "{left_out:?}");
        assert_eq!(names(&kept), names(&every()));
    }

    /// #747, criterion 3: the macOS job runs, with the system's own bash,
    /// each script test that `cargo xtask ci` runs on macOS, so a script that
    /// bash 3.2 cannot run is red there.
    #[test]
    fn ci_747_the_macos_job_runs_every_script_test_under_the_systems_bash() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/ci.yml");
        let text = std::fs::read_to_string(path).expect("read ci.yml");
        let on_macos: Vec<String> = parse_ci_yml_steps(&text, |condition| {
            condition.is_some_and(|condition| condition.contains("'macOS'"))
        })
        .into_iter()
        .map(|c| c.command)
        .collect();
        let first = on_macos
            .iter()
            .position(|c| c == "export PATH=\"/bin:$PATH\"")
            .expect("the step puts the system's bash first");
        let scripts: Vec<String> =
            for_system(steps("<base>", "<head>", "xtask", true, true), "macos")
                .0
                .into_iter()
                .map(|step| step.display)
                .filter(|display| display.contains(".test."))
                .collect();
        assert!(scripts.len() >= 4, "{scripts:?}");
        assert_eq!(
            on_macos.get(first + 1..first + 1 + scripts.len()),
            Some(&scripts[..])
        );
    }

    /// #534 on `main` after #251: the harness tests run `callgate` from the
    /// build job's `callgate-binaries.tar`, and `serve` finds its two workers
    /// and its type checker beside itself (`beside_this_binary` in serve.rs).
    /// So the build job builds each of them and `callgate`, and the tar packs
    /// each, as the self-hosted bench job the shards replace built
    /// `callgate-typecheck` for the harness too.
    #[test]
    fn ci_534_the_harness_binaries_are_every_one_serve_finds_beside_itself() {
        let serve = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/callgate/src/serve.rs"),
        )
        .expect("read serve.rs");
        let beside: Vec<&str> = serve
            .split("beside_this_binary(\"")
            .skip(1)
            .filter_map(|rest| rest.split_once('"').map(|(name, _)| name))
            .collect();
        assert!(beside.contains(&"callgate-typecheck"), "{beside:?}");
        let commands: Vec<String> = ci_yml_commands()
            .into_iter()
            .filter(|c| c.job == "build")
            .map(|c| c.command)
            .collect();
        let words = |prefix: &str| -> Vec<String> {
            commands
                .iter()
                .find(|c| c.starts_with(prefix))
                .unwrap_or_else(|| panic!("the build job runs no `{prefix}…`: {commands:?}"))
                .split_whitespace()
                .map(str::to_owned)
                .collect()
        };
        // The reviewer's second read of `b73265bc`, finding 2 (the
        // architect's ruling 8105054694): the tar packs the build without
        // test hooks, the feature set that ships. The test archive's build
        // turns `callgate/test-hooks` on (`callgate-cli`'s dev-dependency)
        // and writes the same paths, so the pack comes directly after
        // `cargo build` and before the archive. The conformance suite runs
        // between them (#738): after the pack, so nothing it builds is
        // packed, and before the archive, so its own build of callgate finds
        // the binaries without test hooks already built.
        let at = |prefix: &str| {
            commands
                .iter()
                .position(|c| c.starts_with(prefix))
                .unwrap_or_else(|| panic!("the build job runs no `{prefix}…`: {commands:?}"))
        };
        let build = at("cargo build ");
        assert_eq!(
            (
                at("tar -cf callgate-binaries.tar "),
                at("cargo xtask mcp-conformance"),
                at("cargo nextest archive ")
            ),
            (build + 1, build + 2, build + 3),
            "build, pack, the conformance suite, archive, in that order: {commands:?}"
        );
        // `cargo xtask ci` keeps that order: its build of the binaries comes
        // after the tests, which build with the hooks, and directly before
        // the two parts of the harness tests.
        let names: Vec<&str> = steps("<base>", "<head>", "xtask", true, true)
            .iter()
            .map(|step| step.name)
            .collect();
        let position = |name: &str| {
            names
                .iter()
                .position(|n| *n == name)
                .unwrap_or_else(|| panic!("no step {name}: {names:?}"))
        };
        let mirrored = position("build: the binaries the tests start");
        assert!(
            position("test: tests, doctests and snapshots") < mirrored,
            "{names:?}"
        );
        assert_eq!(
            names[mirrored + 1..mirrored + 3],
            [
                "bench: harness tests on workers",
                "bench serial: the serial harness tests"
            ],
            "{names:?}"
        );
        let built = words("cargo build ");
        let packed = words("tar -cf callgate-binaries.tar ");
        for name in std::iter::once("callgate").chain(beside.iter().copied()) {
            assert!(
                built.windows(2).any(|w| w[0] == "--bin" && w[1] == name),
                "the build job does not build {name}: {built:?}"
            );
            assert!(
                packed.iter().any(|w| w == name),
                "the tar does not pack {name}: {packed:?}"
            );
        }
    }

    /// How this machine runs a `ci.yml` command: zizmor through `uvx`, with
    /// the default output instead of GitHub's annotation format.
    fn local_equivalent(command: &str) -> String {
        command
            .replace("pipx run zizmor", "uvx zizmor")
            .replace(" --format=github", "")
    }

    #[test]
    fn ci_runs_every_command_that_ci_yml_runs_with_its_jobs_timeout() {
        let steps = steps("<base>", "<head>", "xtask", true, true);
        let commands = ci_yml_commands();
        assert!(commands.len() >= 14, "found only {commands:#?} in ci.yml");
        // A command more than one job runs is paired in order: the nth in
        // ci.yml with the nth step that runs it, so each is held to its own
        // job's timeout.
        let mut paired = std::collections::BTreeSet::new();
        for ci in &commands {
            if RUNNER_SETUP.contains(&ci.command.as_str())
                || SPLIT_ONLY.contains(&ci.command.as_str())
                || AFTER_THE_PASS.contains(&ci.command.as_str())
            {
                continue;
            }
            let local = local_equivalent(&ci.command);
            let found = steps
                .iter()
                .enumerate()
                .find(|(i, s)| s.display == local && !paired.contains(i));
            let Some((index, step)) = found else {
                panic!(
                    "ci.yml job `{}` runs `{}`, which `cargo xtask ci` does not run. Add a step \
                     for it, or add it to RUNNER_SETUP if it only sets up a GitHub runner.",
                    ci.job, ci.command
                );
            };
            paired.insert(index);
            assert_eq!(
                step.timeout, ci.timeout,
                "`{}` times out after its job `{}`'s timeout-minutes",
                step.display, ci.job
            );
        }
        for step in &steps {
            if RUN_SPLIT.contains(&step.display.as_str()) {
                continue;
            }
            assert!(
                commands
                    .iter()
                    .any(|ci| local_equivalent(&ci.command) == step.display),
                "`cargo xtask ci` runs `{}`, which ci.yml does not",
                step.display
            );
        }
    }

    /// TRU-003: the fuzz build, here and in ci.yml, uses the nightly that
    /// nightly.yml fuzzes with, so a target that builds on a pull request
    /// also builds for the nightly run.
    #[test]
    fn the_fuzz_build_uses_the_nightly_that_nightly_yml_fuzzes_with() {
        let workflows = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows");
        let nightly_yml =
            std::fs::read_to_string(workflows.join("nightly.yml")).expect("nightly.yml");
        let pinned = nightly_yml
            .lines()
            .find_map(|line| line.trim().strip_prefix("NIGHTLY: "))
            .expect("nightly.yml sets NIGHTLY");
        let ci_yml = std::fs::read_to_string(workflows.join("ci.yml")).expect("ci.yml");
        // A dated nightly, `nightly-YYYY-MM-DD`.
        let named: Vec<&str> = ci_yml
            .lines()
            .filter(|l| l.contains("nightly-20"))
            .collect();
        assert!(!named.is_empty(), "ci.yml names no nightly");
        for line in named {
            assert!(
                line.contains(pinned),
                "ci.yml's `{}` is not {pinned}",
                line.trim()
            );
        }
        let steps = steps("b", "h", "x", false, false);
        let build = steps
            .iter()
            .find(|s| s.display.ends_with("fuzz build"))
            .expect("a fuzz build step");
        assert_eq!(build.display, format!("cargo +{pinned} fuzz build"));
    }

    /// TRU-003 (M1 of the architect's read of #315): a fuzz/Cargo.lock the
    /// manifests no longer match fails before the fuzz build, which would
    /// otherwise resolve it again.
    #[test]
    fn tru_003_a_stale_fuzz_lock_fails_before_the_fuzz_build() {
        let steps = steps("<base>", "<head>", "xtask", true, true);
        let at = |display: &str| {
            steps
                .iter()
                .position(|s| s.display == display)
                .unwrap_or_else(|| panic!("no step `{display}`"))
        };
        let locked = at("cargo tree --locked --manifest-path fuzz/Cargo.toml --depth 0");
        let build = at("cargo +nightly-2026-10-31 fuzz build");
        assert!(locked < build, "the lock is checked after the fuzz build");
    }

    #[test]
    fn zizmor_runs_offline_without_a_token_and_bench_only_with_its_lock() {
        let steps = steps("b", "h", "x", false, false);
        let zizmor = steps.iter().find(|s| s.name == "zizmor").expect("zizmor");
        assert!(zizmor.display.ends_with("--offline"), "{}", zizmor.display);
        assert!(!steps.iter().any(|s| s.name.starts_with("bench")));
    }

    #[test]
    fn variables_that_change_results_are_removed_and_others_kept() {
        for name in [
            "INSTA_FORCE_PASS",
            "INSTA_UPDATE",
            "NEXTEST_RETRIES",
            "NEXTEST_PROFILE",
            "CALLGATE_MOCK_SERVER",
            "CALLGATE_TEST_KEYCHAIN",
            "RUSTFLAGS",
            "RUSTDOCFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
        ] {
            assert!(changes_results(name), "{name} should be removed");
        }
        for name in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "CARGO_TARGET_DIR",
            "RUSTC_WRAPPER",
            "GH_TOKEN",
            "CI",
        ] {
            assert!(!changes_results(name), "{name} should be kept");
        }
    }

    #[test]
    fn shell_globs_expand_like_the_shell() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let expanded = expand(&root, &[".github/scripts/*.sh".to_owned(), "-x".to_owned()]);
        assert!(
            expanded.contains(&".github/scripts/dco-check.sh".to_owned()),
            "{expanded:?}"
        );
        assert_eq!(expanded.last().map(String::as_str), Some("-x"));
    }

    /// The architect's read of #585 (8112157516, item 1): the suite's
    /// real-binary tests ran in no automatic path, since the conformance step
    /// had no `CALLGATE_BIN`. It gets the callgate `xtask ci` built, as the
    /// bench step does.
    #[test]
    fn ben_005_the_conformance_step_gets_the_callgate_it_built() {
        let steps = steps("<base>", "<head>", "xtask", true, true);
        let step = steps
            .iter()
            .find(|step| step.name == "conformance: suite self-tests")
            .expect("the conformance step");
        let Run::Command { env, .. } = &step.run else {
            panic!("the conformance step is a command");
        };
        assert!(
            env.contains(&("CALLGATE_BIN", "<target>/debug/callgate")),
            "{env:?}"
        );
    }

    /// EXE-003, #422 as ruled: the steps that can start a worker run with
    /// the run's own `TMPDIR`, and the other steps do not.
    #[test]
    fn exe_003_every_step_that_can_start_a_worker_runs_with_the_runs_tmpdir() {
        let steps = steps("<base>", "<head>", "xtask", true, true);
        let own: Vec<&str> = steps
            .iter()
            .filter(|step| step.own_tmpdir)
            .map(|step| step.name)
            .collect();
        assert_eq!(
            own,
            [
                "test: tests, doctests and snapshots",
                "build: the official MCP conformance suite on both revisions",
                "bench: harness tests on workers",
                "bench serial: the serial harness tests",
                "conformance: suite self-tests",
            ]
        );
        let tmpdir = fresh_tmpdir().expect("a TMPDIR");
        let log = tmpdir.join("step.log");
        let printing = |own_tmpdir| Step {
            name: "prints TMPDIR",
            display: String::new(),
            timeout: Duration::from_secs(30),
            run: Run::Command {
                program: "sh".into(),
                args: vec!["-c".into(), "printf %s \"$TMPDIR\"".into()],
                dir: None,
                env: Vec::new(),
            },
            apart: false,
            own_tmpdir,
        };
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let (_, output) = execute(root, &printing(true), &[], &log, &tmpdir);
        assert_eq!(output, tmpdir.display().to_string());
        let (_, output) = execute(root, &printing(false), &[], &log, &tmpdir);
        assert_ne!(output, tmpdir.display().to_string());
        let _ = std::fs::remove_dir_all(tmpdir);
    }

    /// EXE-003, #422 as ruled: after the steps, any `callgate-serve-*` or
    /// `callgate-worker-*` directly in the run's `TMPDIR` fails the check,
    /// which names them and keeps the directory; none, and it is removed.
    #[test]
    fn exe_003_a_scratch_directory_left_in_the_runs_tmpdir_fails_the_check() {
        let clean = fresh_tmpdir().expect("a TMPDIR");
        assert!(
            clean.starts_with(std::env::temp_dir()),
            "{}",
            clean.display()
        );
        std::fs::create_dir(clean.join("unrelated")).expect("not callgate's");
        let (outcome, message) = check_scratch(&clean);
        assert_eq!(outcome, Outcome::Passed, "{message}");
        assert!(!clean.exists(), "a TMPDIR with nothing left is removed");

        let left = fresh_tmpdir().expect("a TMPDIR");
        // Planted as a killed serve and a worker of main's code leave them.
        std::fs::create_dir(left.join("callgate-serve-planted")).expect("plant");
        std::fs::create_dir(left.join("callgate-worker-planted")).expect("plant");
        let (outcome, message) = check_scratch(&left);
        assert_eq!(outcome, Outcome::Failed);
        assert!(message.contains(&left.display().to_string()), "{message}");
        assert!(
            message.contains("callgate-serve-planted, callgate-worker-planted"),
            "{message}"
        );
        assert!(left.exists(), "a TMPDIR with something left is kept");
        let _ = std::fs::remove_dir_all(left);
    }

    #[test]
    fn a_step_reports_its_output_and_exit_status() {
        let dir = std::env::temp_dir().join(format!("xtask-ci-test-{}-ok", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let log = dir.join("step.log");
        let (outcome, output) = run_bounded(
            Command::new("sh").args(["-c", "echo out; echo err >&2; exit 3"]),
            Duration::from_secs(30),
            &log,
        )
        .expect("runs");
        assert_eq!(outcome, Outcome::Failed);
        assert_eq!(output, "out\nerr\n");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_step_past_its_timeout_is_stopped_with_everything_it_started() {
        let dir = std::env::temp_dir().join(format!("xtask-ci-test-{}-hang", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let log = dir.join("step.log");
        let started = Instant::now();
        // A grandchild that would outlive its parent, as a hung test binary
        // outlives a killed cargo.
        let (outcome, output) = run_bounded(
            Command::new("sh").args(["-c", "sh -c 'sleep 60' & echo $!; wait"]),
            Duration::from_millis(500),
            &log,
        )
        .expect("runs");
        assert_eq!(outcome, Outcome::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
        let grandchild = output.trim();
        // Killed, it may stay a zombie until whoever adopted it reaps it.
        let alive = || {
            let state = stdout(Command::new("ps").args(["-o", "stat=", "-p", grandchild]));
            state.is_some_and(|state| !state.starts_with('Z'))
        };
        let gone_by = Instant::now() + Duration::from_secs(5);
        while alive() && Instant::now() < gone_by {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!alive(), "process {grandchild} survived the timeout");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ages_read_in_minutes_then_hours() {
        assert_eq!(describe(Duration::from_secs(5 * 60 + 59)), "5 min");
        assert_eq!(describe(minutes(119)), "119 min");
        assert_eq!(describe(minutes(150)), "2 h");
    }
}
