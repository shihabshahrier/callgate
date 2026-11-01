//! `cargo xtask ci [--base <rev>]`: the checks `.github/workflows/ci.yml`
//! runs on a pull request, run on this machine. While GitHub Actions is
//! unavailable, a pull request shows this command's report, headed by the
//! commit it ran on, as its green check.
//!
//! Each step runs the command `ci.yml` runs, with two local equivalents:
//! zizmor through `uvx` (no `pipx` here; offline unless a GitHub token is
//! set), and the changelog checks through this xtask binary itself.

use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

/// Lines of a failing step's output that the report shows.
const TAIL_LINES: usize = 40;

/// The base a pull request is checked against when `--base` is not given.
pub const DEFAULT_BASE: &str = "origin/main";

/// One check.
struct Step {
    /// The `ci.yml` job (and step) it stands for.
    name: &'static str,
    /// What runs, as `ci.yml` writes it.
    display: String,
    run: Run,
}

enum Run {
    /// A command, in the workspace root or a directory below it.
    Command {
        program: String,
        args: Vec<String>,
        dir: Option<&'static str>,
        env: Vec<(&'static str, &'static str)>,
    },
    /// `ci.yml`'s shell check that no pending snapshot is committed.
    NoPendingSnapshots,
}

/// The checks, in `ci.yml`'s job order. `base` and `head` are the revisions
/// the DCO and changelog checks compare; `xtask` runs this binary.
fn steps(base: &str, head: &str, xtask: &str, bench: bool, zizmor_online: bool) -> Vec<Step> {
    let command =
        |name, program: &str, args: &[&str], dir, env: &[(&'static str, &'static str)]| {
            let display = std::iter::once(program)
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            Step {
                name,
                display,
                run: Run::Command {
                    program: program.to_owned(),
                    args: args.iter().map(|a| (*a).to_owned()).collect(),
                    dir,
                    env: env.to_vec(),
                },
            }
        };
    // The changelog checks run this binary, shown as `cargo xtask`.
    let xtask_step = |name, args: &[&str]| {
        let mut step = command(name, xtask, args, None, &[]);
        step.display = format!("cargo xtask {}", args.join(" "));
        step
    };
    let mut steps = vec![
        Step {
            name: "test: no pending snapshots committed",
            display: "git ls-files '*.snap.new' '*.pending-snap'".into(),
            run: Run::NoPendingSnapshots,
        },
        command("fmt", "cargo", &["fmt", "--all", "--check"], None, &[]),
        command(
            "clippy",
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
        // `CI` makes insta behave as on CI (it never writes snapshot files);
        // `RUST_BACKTRACE` is set as `ci.yml` sets it.
        command(
            "test: tests, doctests and snapshots",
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
        ),
        command(
            "cargo-deny",
            "cargo",
            &["deny", "--locked", "check"],
            None,
            &[],
        ),
    ];
    if bench {
        steps.push(command(
            "bench: harness tests",
            "uv",
            &["run", "--locked", "pytest", "-q"],
            Some("bench"),
            &[],
        ));
        steps.push(command(
            "bench: lint the harness",
            "uvx",
            &["ruff@0.14.0", "check", "bench"],
            None,
            &[],
        ));
    }
    let mut zizmor = vec!["zizmor@1.31.1", ".github/"];
    if !zizmor_online {
        zizmor.push("--offline");
    }
    steps.push(command("zizmor", "uvx", &zizmor, None, &[]));
    steps.push(command(
        "dco: lint the DCO check",
        "shellcheck",
        &[".github/scripts/*.sh"],
        None,
        &[],
    ));
    steps.push(command(
        "dco: test the DCO check",
        ".github/scripts/dco-check.test.sh",
        &[],
        None,
        &[],
    ));
    steps.push(command(
        "dco: every commit has a matching Signed-off-by",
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
    steps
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

    println!(
        "cargo xtask ci at {head}{}",
        if dirty {
            " (UNCOMMITTED CHANGES: this report does not stand for the commit)"
        } else {
            " (clean tree)"
        }
    );
    println!("base {base} = {base_sha}");
    if let Some(rustc) = stdout(Command::new("rustc").arg("--version").current_dir(root)) {
        println!("{rustc}");
    }
    let started = Instant::now();
    let mut failed = Vec::new();
    for step in &steps {
        let began = Instant::now();
        let (ok, output) = execute(root, step);
        let seconds = began.elapsed().as_secs_f64();
        println!(
            "{} {} ({seconds:.1} s): {}",
            if ok { "ok  " } else { "FAIL" },
            step.name,
            step.display
        );
        // nextest's count of tests run, passed and skipped.
        for line in output
            .lines()
            .filter(|l| l.trim_start().starts_with("Summary ["))
        {
            println!("       {}", line.trim());
        }
        if !ok {
            for line in tail(&output, TAIL_LINES) {
                println!("       {line}");
            }
            failed.push(step.name);
        }
    }
    let total = started.elapsed().as_secs_f64();
    if failed.is_empty() {
        println!("all {} checks passed in {total:.0} s", steps.len());
        if dirty {
            println!("but the tree has uncommitted changes: commit them and run again");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    } else {
        println!(
            "{} of {} checks failed in {total:.0} s: {}",
            failed.len(),
            steps.len(),
            failed.join(", ")
        );
        ExitCode::FAILURE
    }
}

/// Runs `step`; whether it passed, and its output (stdout then stderr).
fn execute(root: &Path, step: &Step) -> (bool, String) {
    match &step.run {
        Run::NoPendingSnapshots => match git(root, &["ls-files", "*.snap.new", "*.pending-snap"]) {
            Some(pending) if pending.is_empty() => (true, String::new()),
            Some(pending) => (
                false,
                format!(
                    "pending snapshots are committed; review them with `cargo insta review`:\n{pending}"
                ),
            ),
            None => (false, "cannot run git ls-files".into()),
        },
        Run::Command {
            program,
            args,
            dir,
            env,
        } => {
            let mut command = Command::new(program);
            command
                .args(expand(root, args))
                .current_dir(dir.map_or_else(|| root.to_path_buf(), |dir| root.join(dir)))
                .envs(env.iter().copied())
                .stdin(Stdio::null());
            match command.output() {
                Ok(output) => {
                    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
                    text.push_str(&String::from_utf8_lossy(&output.stderr));
                    (output.status.success(), text)
                }
                Err(error) => (false, format!("cannot run `{program}`: {error}")),
            }
        }
    }
}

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

    /// Every command a `ci.yml` step runs (one-line `run:` values and the
    /// lines of `run: |` blocks), with the event's revisions as `<base>` and
    /// `<head>`. The shell plumbing of the pending-snapshot check is left out:
    /// `Run::NoPendingSnapshots` stands for it.
    fn ci_yml_commands() -> Vec<String> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/ci.yml");
        let text = std::fs::read_to_string(path).expect("read ci.yml");
        let mut commands = Vec::new();
        let mut block_indent: Option<usize> = None;
        for line in text.lines() {
            let indent = line.len() - line.trim_start().len();
            let trimmed = line.trim();
            if let Some(block) = block_indent {
                if trimmed.is_empty() || indent > block {
                    commands.push(trimmed.to_owned());
                    continue;
                }
                block_indent = None;
            }
            let Some(value) = trimmed
                .strip_prefix("- run:")
                .or_else(|| trimmed.strip_prefix("run:"))
            else {
                continue;
            };
            let value = value.trim();
            if value == "|" {
                block_indent = Some(indent);
            } else {
                commands.push(value.to_owned());
            }
        }
        commands
            .into_iter()
            .map(|c| {
                c.replace("\"$BASE_SHA\"", "<base>")
                    .replace("\"$HEAD_SHA\"", "<head>")
            })
            .filter(|c| {
                [
                    "cargo ",
                    ".github/scripts/",
                    "shellcheck ",
                    "uv ",
                    "uvx ",
                    "pipx ",
                ]
                .iter()
                .any(|start| c.starts_with(start))
            })
            .filter(|c| c != "rustup toolchain install")
            .collect()
    }

    /// How this machine runs a `ci.yml` command that needs a runner tool.
    fn local_equivalent(command: &str) -> String {
        match command {
            // No pipx here; the GitHub annotation format is for Actions only.
            "pipx run zizmor==1.31.1 --format=github .github/" => {
                "uvx zizmor@1.31.1 .github/".into()
            }
            other => other.into(),
        }
    }

    #[test]
    fn ci_runs_every_command_that_ci_yml_runs() {
        let steps = steps("<base>", "<head>", "xtask", true, true);
        let displays: Vec<&str> = steps.iter().map(|s| s.display.as_str()).collect();
        let commands = ci_yml_commands();
        assert!(commands.len() >= 10, "found only {commands:?} in ci.yml");
        for command in commands {
            let local = local_equivalent(&command);
            assert!(
                displays.contains(&local.as_str()),
                "ci.yml runs `{command}`, which `cargo xtask ci` does not:\n{displays:#?}"
            );
        }
    }

    #[test]
    fn zizmor_runs_offline_without_a_token_and_bench_only_with_its_lock() {
        let steps = steps("b", "h", "x", false, false);
        let zizmor = steps.iter().find(|s| s.name == "zizmor").expect("zizmor");
        assert!(zizmor.display.ends_with("--offline"), "{}", zizmor.display);
        assert!(!steps.iter().any(|s| s.name.starts_with("bench")));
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
}
