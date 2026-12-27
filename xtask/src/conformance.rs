//! `cargo xtask mcp-conformance`: the official MCP conformance suite against
//! callgate as a server, on both protocol revisions (EXP-001, #19;
//! docs/plan/phase-1-gate.md, S6).
//!
//! It installs the pinned suite and the reference "everything" server from
//! `tests/mcp-conformance/package-lock.json` (`npm ci`, no install scripts),
//! builds `callgate`, runs `callgate serve --http` in passthrough mode in
//! front of the everything server, and runs the suite once per revision
//! with `tests/mcp-conformance/baseline.yml` as the expected failures. It
//! fails on any failure the baseline does not list, and on a baseline entry
//! that now passes. Results go to `target/mcp-conformance/<revision>/`.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};

/// The protocol revisions callgate serves (EXP-001).
const REVISIONS: [&str; 2] = ["2025-11-25", "2026-07-28"];

/// A scenario's time limit, in milliseconds.
const SCENARIO_TIMEOUT_MS: &str = "30000";

pub(crate) fn run(root: &Path) -> ExitCode {
    match run_suite(root) {
        Ok(true) => {
            println!("mcp-conformance: ok on {}", REVISIONS.join(" and "));
            ExitCode::SUCCESS
        }
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("mcp-conformance: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_suite(root: &Path) -> Result<bool, String> {
    let suite = root.join("tests/mcp-conformance");
    step(
        Command::new("npm")
            .args(["ci", "--ignore-scripts", "--no-audit", "--no-fund"])
            .current_dir(&suite),
        "npm ci in tests/mcp-conformance",
    )?;
    let built = build_binaries(Path::new(env!("CARGO")), root)?;

    let work = root.join("target/mcp-conformance");
    let config_dir = work.join("serve");
    std::fs::create_dir_all(&config_dir).map_err(|e| format!("{}: {e}", config_dir.display()))?;
    let everything =
        suite.join("node_modules/@modelcontextprotocol/server-everything/dist/index.js");
    let node = which("node")?;
    std::fs::write(
        config_dir.join("callgate.toml"),
        config(&node, &everything, &config_dir.join("journal.db")),
    )
    .map_err(|e| format!("write callgate.toml: {e}"))?;
    pin_every_tool(&built, &config_dir)?;

    let mut serve = Serve::start(&built, &config_dir)?;
    let url = serve.url.clone();
    println!("mcp-conformance: callgate serves {url} (passthrough, everything server 2.1.0)");

    let mut passed = true;
    for revision in REVISIONS {
        let out = work.join(revision);
        let _ = std::fs::remove_dir_all(&out);
        let status = Command::new(&node)
            .arg(suite.join("node_modules/@modelcontextprotocol/conformance/dist/index.js"))
            .args(["server", "--url", &url, "--requirements", revision])
            .arg("--expected-failures")
            .arg(suite.join("baseline.yml"))
            .args(["--timeout", SCENARIO_TIMEOUT_MS, "-o"])
            .arg(&out)
            .current_dir(&suite)
            .status()
            .map_err(|e| format!("run the conformance suite: {e}"))?;
        println!(
            "mcp-conformance: {revision}: {}",
            if status.success() { "ok" } else { "FAIL" }
        );
        passed &= status.success();
    }
    serve.stop();
    Ok(passed)
}

/// Pins every tool the everything server lists, as an operator would at
/// setup (CON-004): `callgate tools list` records them, and `callgate tools
/// accept --all` writes `callgate.lock`. A lock from an earlier run is
/// removed first, so the run pins the server as it is now.
fn pin_every_tool(built: &Built, dir: &Path) -> Result<(), String> {
    let lock = dir.join("callgate.lock");
    if lock.exists() {
        std::fs::remove_file(&lock).map_err(|e| format!("remove {}: {e}", lock.display()))?;
    }
    for args in [&["tools", "list"][..], &["tools", "accept", "--all"][..]] {
        let status = callgate(built, dir)
            .args(args)
            .arg("--config")
            .arg(dir.join("callgate.toml"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| format!("run callgate {}: {e}", args.join(" ")))?;
        if !status.success() {
            return Err(format!("callgate {} failed: {status}", args.join(" ")));
        }
    }
    Ok(())
}

/// A passthrough config with the everything server and every tool allowed.
fn config(node: &Path, everything: &Path, journal: &Path) -> String {
    format!(
        "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {journal:?}\n\n\
         [server.everything]\ncommand = {node:?}\nargs    = [{everything:?}, \"stdio\"]\n\n\
         [[rule]]\nid      = \"all\"\ntools   = [\"*\"]\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", journal.display()),
        node = node.display().to_string(),
        everything = everything.display().to_string(),
    )
}

/// `callgate serve --http 127.0.0.1:0` and the URL it announced.
struct Serve {
    child: Child,
    url: String,
}

impl Serve {
    fn start(built: &Built, dir: &Path) -> Result<Serve, String> {
        let mut child = callgate(built, dir)
            .args(["serve", "--http", "127.0.0.1:0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("start {}: {e}", built.callgate.display()))?;
        let stdout = child.stdout.take().ok_or("no stdout from callgate serve")?;
        let mut line = String::new();
        BufReader::new(stdout)
            .read_line(&mut line)
            .map_err(|e| format!("read callgate serve's first line: {e}"))?;
        let Some(url) = line.trim_end().strip_prefix("listening ") else {
            let _ = child.kill();
            return Err(format!("callgate serve did not announce a URL: {line:?}"));
        };
        Ok(Serve {
            url: url.to_owned(),
            child,
        })
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Serve {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The binaries the suite runs, as its build made them.
#[derive(Debug, PartialEq, Eq)]
struct Built {
    callgate: PathBuf,
    /// The schema worker `serve` starts (#347): today the one beside
    /// `callgate`, where `serve` looks for it.
    schema_worker: PathBuf,
}

/// `callgate` as the suite runs it: in `dir`, with an empty environment
/// but for `PATH` and `HOME`.
fn callgate(built: &Built, dir: &Path) -> Command {
    let mut command = Command::new(&built.callgate);
    command
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir);
    command
}

/// Builds the binaries the suite runs with `cargo` in `root` (#631).
fn build_binaries(cargo: &Path, root: &Path) -> Result<Built, String> {
    let callgate = build_callgate(cargo, root)?;
    let schema_worker = callgate.with_file_name("callgate-schema-worker");
    Ok(Built {
        callgate,
        schema_worker,
    })
}

/// Builds `callgate` with `cargo` in `root`, and the path of the binary
/// it built, as cargo reports it (#631): `CARGO_TARGET_DIR` or
/// `build.target-dir` can put the target directory outside the
/// repository, and a fixed path there would run a stale build, or none.
/// The diagnostics go to stderr as usual; the JSON messages are read from
/// stdout, as the gate script reads them (scripts/phase2-gate.sh).
fn build_callgate(cargo: &Path, root: &Path) -> Result<PathBuf, String> {
    let what = "cargo build -p callgate-cli";
    let built = Command::new(cargo)
        .args([
            "build",
            "--quiet",
            "--locked",
            "--message-format=json-render-diagnostics",
            "-p",
            "callgate-cli",
            "--bin",
            "callgate",
        ])
        .current_dir(root)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("{what}: {e}"))?;
    if !built.status.success() {
        return Err(format!("{what} failed ({})", built.status));
    }
    built_executable(&String::from_utf8_lossy(&built.stdout), "callgate")
        .ok_or_else(|| format!("{what} did not say where it built callgate"))
}

/// The executable of binary target `name` in cargo's JSON messages (one
/// object per line, `compiler-artifact` with `executable`).
fn built_executable(messages: &str, name: &str) -> Option<PathBuf> {
    messages
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|message| message["reason"] == "compiler-artifact")
        .filter(|message| message["target"]["name"] == name)
        .filter(|message| {
            message["target"]["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "bin"))
        })
        .find_map(|message| message["executable"].as_str().map(PathBuf::from))
}

fn step(command: &mut Command, what: &str) -> Result<(), String> {
    let status = command.status().map_err(|e| format!("{what}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what} failed ({status})"))
    }
}

/// `program`'s path on `PATH`.
fn which(program: &str) -> Result<PathBuf, String> {
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| format!("{program} is not on PATH (Node.js 20 or later is needed)"))
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// A stand-in for cargo. Asked for JSON messages
    /// (`--message-format=json…`), it says, as cargo does, that it built
    /// `callgate` at `built`, and makes that file; asked for none, it prints
    /// nothing, as a `--quiet` build does. With `says_nothing`, it builds
    /// `built` and reports no artifact at all.
    fn fake_cargo(dir: &Path, built: &Path, says_nothing: bool) -> PathBuf {
        let cargo = dir.join("cargo");
        let artifact = serde_json::json!({
            "reason": "compiler-artifact",
            "package_id": "path+file:///repo/crates/callgate-cli#callgate-cli@0.0.1",
            "target": {"kind": ["bin"], "crate_types": ["bin"], "name": "callgate"},
            "executable": built,
            "fresh": false,
        });
        let finished = serde_json::json!({"reason": "build-finished", "success": true});
        let said = if says_nothing {
            format!("printf '%s\\n' '{finished}'")
        } else {
            format!("printf '%s\\n' '{artifact}' '{finished}'")
        };
        let script = format!(
            "#!/bin/sh\nmkdir -p '{dir}'\nprintf 'built\\n' > '{built}'\n\
             for arg in \"$@\"; do case \"$arg\" in --message-format=json*) {said} ;; esac; done\n",
            dir = built.parent().expect("a directory").display(),
            built = built.display(),
        );
        std::fs::write(&cargo, script).expect("write the stand-in");
        std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        cargo
    }

    #[test]
    fn ops_631_a_target_directory_outside_the_repository_is_where_callgate_runs_from() {
        // #631, row 1: CARGO_TARGET_DIR outside the repository, and no
        // `target/debug/callgate` in it. The suite runs the binary cargo
        // says it built.
        let tmp = tempfile::tempdir().expect("dir");
        let root = tmp.path().join("repo");
        std::fs::create_dir_all(&root).expect("the repository");
        let built = tmp.path().join("elsewhere/debug/callgate");
        let cargo = fake_cargo(tmp.path(), &built, false);
        assert_eq!(build_callgate(&cargo, &root), Ok(built));
    }

    #[test]
    fn ops_631_a_stale_callgate_in_the_repository_is_not_what_runs() {
        // #631, row 2: an older build left `target/debug/callgate` in the
        // repository; the suite still runs the binary this build made.
        let tmp = tempfile::tempdir().expect("dir");
        let root = tmp.path().join("repo");
        std::fs::create_dir_all(root.join("target/debug")).expect("the repository");
        std::fs::write(root.join("target/debug/callgate"), "stale\n").expect("a stale binary");
        let built = tmp.path().join("elsewhere/debug/callgate");
        let cargo = fake_cargo(tmp.path(), &built, false);
        assert_eq!(build_callgate(&cargo, &root), Ok(built));
    }

    #[test]
    fn ops_631_a_build_that_names_no_callgate_runs_nothing() {
        // A build whose messages name no `callgate` binary is an error, not
        // a fall back to a fixed path, where a stale one may be.
        let tmp = tempfile::tempdir().expect("dir");
        let root = tmp.path().join("repo");
        std::fs::create_dir_all(root.join("target/debug")).expect("the repository");
        std::fs::write(root.join("target/debug/callgate"), "stale\n").expect("a stale binary");
        let built = tmp.path().join("elsewhere/debug/callgate");
        let cargo = fake_cargo(tmp.path(), &built, true);
        let error = build_callgate(&cargo, &root).expect_err("no callgate named");
        assert!(error.contains("callgate"), "{error}");
    }
}
