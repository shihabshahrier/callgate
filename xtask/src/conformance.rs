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
    /// The schema worker `serve` starts (#347), given to it in
    /// CALLGATE_SCHEMA_WORKER, so `serve` does not look beside `callgate`,
    /// where an older build may have left one.
    schema_worker: PathBuf,
    /// The type checker `serve` checks each script with (EXE-005), given to
    /// it in CALLGATE_TYPECHECK, as the schema worker is (#661).
    typecheck: PathBuf,
}

/// `callgate` as the suite runs it: in `dir`, with an empty environment
/// but for `PATH`, `HOME`, and CALLGATE_SCHEMA_WORKER, the worker the
/// suite's build made (the architect's finding on #639).
fn callgate(built: &Built, dir: &Path) -> Command {
    callgate_with_tmpdir(built, dir, std::env::var_os("TMPDIR"))
}

/// `callgate` in `dir` with only the variables it needs, and `tmpdir` as its
/// TMPDIR when there is one: the workers `serve` starts keep their scratch
/// there, where the caller checks that nothing is left (EXE-003, #422;
/// `cargo xtask ci` gives this suite's step a TMPDIR of its own, #738).
fn callgate_with_tmpdir(built: &Built, dir: &Path, tmpdir: Option<std::ffi::OsString>) -> Command {
    let mut command = Command::new(&built.callgate);
    command
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("CALLGATE_SCHEMA_WORKER", &built.schema_worker)
        .env("CALLGATE_TYPECHECK", &built.typecheck);
    if let Some(tmpdir) = tmpdir {
        command.env("TMPDIR", tmpdir);
    }
    command
}

/// Builds the binaries the suite runs, `callgate`, and the schema worker and
/// the type checker `serve` starts (#661), in one call of `cargo` in `root`,
/// and their paths as
/// cargo reports them (#631): `CARGO_TARGET_DIR` or `build.target-dir` can
/// put the target directory outside the repository, and a fixed path there
/// would run a stale build, or none. Any one missing from cargo's
/// messages is an error. The diagnostics go to stderr as usual; the JSON
/// messages are read from stdout, as the gate script reads them
/// (scripts/phase2-gate.sh).
fn build_binaries(cargo: &Path, root: &Path) -> Result<Built, String> {
    let what = "cargo build -p callgate-cli -p callgate-schema";
    let built = Command::new(cargo)
        .args([
            "build",
            "--quiet",
            "--locked",
            "--message-format=json-render-diagnostics",
            "-p",
            "callgate-cli",
            "-p",
            "callgate-schema",
            "--bin",
            "callgate",
            "--bin",
            "callgate-schema-worker",
            "--bin",
            "callgate-typecheck",
        ])
        .current_dir(root)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("{what}: {e}"))?;
    if !built.status.success() {
        return Err(format!("{what} failed ({})", built.status));
    }
    let messages = String::from_utf8_lossy(&built.stdout);
    let reported = |name: &str| {
        built_executable(&messages, name)
            .ok_or_else(|| format!("{what} did not say where it built {name}"))
    };
    Ok(Built {
        callgate: reported("callgate")?,
        schema_worker: reported("callgate-schema-worker")?,
        typecheck: reported("callgate-typecheck")?,
    })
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

    fn executable(path: &Path, script: &str) {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("its directory");
        std::fs::write(path, script).expect("write the stand-in");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// A stand-in for cargo. Asked for JSON messages (`--message-format=
    /// json…`), it says, as cargo does, that it built each binary of
    /// `built` whose `--bin` it was asked for, at the path given, and makes
    /// that file; asked for none, it prints nothing, as a `--quiet` build
    /// does. A binary listed in `unsaid` is built and not reported.
    fn fake_cargo(dir: &Path, built: &[(&str, &Path)], unsaid: &[&str]) -> PathBuf {
        let cargo = dir.join("cargo");
        let mut script = String::from("#!/bin/sh\njson=\nbins=\n");
        script.push_str(
            "prev=\nfor arg in \"$@\"; do\n  case \"$arg\" in --message-format=json*) json=1 ;; esac\n  \
             [ \"$prev\" = --bin ] && bins=\"$bins $arg \"\n  prev=$arg\ndone\n",
        );
        for (name, path) in built {
            script.push_str(&format!(
                "case \"$bins\" in *\" {name} \"*)\n  mkdir -p '{dir}'\n  printf 'built\\n' > '{path}'\n",
                dir = path.parent().expect("a directory").display(),
                path = path.display(),
            ));
            if !unsaid.contains(name) {
                let artifact = serde_json::json!({
                    "reason": "compiler-artifact",
                    "target": {"kind": ["bin"], "crate_types": ["bin"], "name": name},
                    "executable": path,
                    "fresh": false,
                });
                script.push_str(&format!(
                    "  [ -n \"$json\" ] && printf '%s\\n' '{artifact}'\n"
                ));
            }
            script.push_str(";;\nesac\n");
        }
        script.push_str("[ -n \"$json\" ] && printf '%s\\n' '{\"reason\":\"build-finished\",\"success\":true}'\nexit 0\n");
        executable(&cargo, &script);
        cargo
    }

    /// Where each stand-in build in `tmp` says it put the type checker
    /// (#661).
    fn checker(tmp: &Path) -> PathBuf {
        tmp.join("elsewhere/debug/callgate-typecheck")
    }

    /// A repository in `tmp`, with a stale `target/debug/callgate` and
    /// `callgate-schema-worker` when `stale`.
    fn repository(tmp: &Path, stale: bool) -> PathBuf {
        let root = tmp.join("repo");
        std::fs::create_dir_all(root.join("target/debug")).expect("the repository");
        if stale {
            for name in ["callgate", "callgate-schema-worker"] {
                std::fs::write(root.join("target/debug").join(name), "stale\n").expect("stale");
            }
        }
        root
    }

    #[test]
    fn ops_631_a_target_directory_outside_the_repository_is_where_callgate_runs_from() {
        // #631, row 1: CARGO_TARGET_DIR outside the repository, and no
        // `target/debug/callgate` in it. The suite runs the binary cargo
        // says it built.
        let tmp = tempfile::tempdir().expect("dir");
        let root = repository(tmp.path(), false);
        let callgate = tmp.path().join("elsewhere/debug/callgate");
        let worker = tmp.path().join("elsewhere/debug/callgate-schema-worker");
        let cargo = fake_cargo(
            tmp.path(),
            &[
                ("callgate", &callgate),
                ("callgate-schema-worker", &worker),
                ("callgate-typecheck", &checker(tmp.path())),
            ],
            &[],
        );
        let built = build_binaries(&cargo, &root).expect("built");
        assert_eq!(built.callgate, callgate);
    }

    #[test]
    fn ops_631_a_stale_callgate_in_the_repository_is_not_what_runs() {
        // #631, row 2: an older build left `target/debug/callgate` in the
        // repository; the suite still runs the binary this build made.
        let tmp = tempfile::tempdir().expect("dir");
        let root = repository(tmp.path(), true);
        let callgate = tmp.path().join("elsewhere/debug/callgate");
        let worker = tmp.path().join("elsewhere/debug/callgate-schema-worker");
        let cargo = fake_cargo(
            tmp.path(),
            &[
                ("callgate", &callgate),
                ("callgate-schema-worker", &worker),
                ("callgate-typecheck", &checker(tmp.path())),
            ],
            &[],
        );
        let built = build_binaries(&cargo, &root).expect("built");
        assert_eq!(built.callgate, callgate);
    }

    #[test]
    fn ops_631_a_build_that_names_no_callgate_runs_nothing() {
        // A build whose messages name no `callgate` binary is an error, not
        // a fall back to a fixed path, where a stale one may be.
        let tmp = tempfile::tempdir().expect("dir");
        let root = repository(tmp.path(), true);
        let callgate = tmp.path().join("elsewhere/debug/callgate");
        let worker = tmp.path().join("elsewhere/debug/callgate-schema-worker");
        let cargo = fake_cargo(
            tmp.path(),
            &[
                ("callgate", &callgate),
                ("callgate-schema-worker", &worker),
                ("callgate-typecheck", &checker(tmp.path())),
            ],
            &["callgate"],
        );
        let error = build_binaries(&cargo, &root).expect_err("no callgate named");
        assert!(error.contains("callgate"), "{error}");
    }

    #[test]
    fn ops_631_the_schema_worker_is_the_one_the_build_reported() {
        // The architect's held finding on #639 (8133508187): `serve` starts
        // the schema worker, so the suite builds it in the same cargo call
        // and runs the one cargo reports, not one an older build left
        // beside `callgate`.
        let tmp = tempfile::tempdir().expect("dir");
        let root = repository(tmp.path(), true);
        let callgate = tmp.path().join("elsewhere/debug/callgate");
        std::fs::create_dir_all(callgate.parent().expect("dir")).expect("dir");
        std::fs::write(
            callgate.with_file_name("callgate-schema-worker"),
            "stale beside callgate\n",
        )
        .expect("a stale worker");
        let worker = tmp.path().join("built-worker/callgate-schema-worker");
        let cargo = fake_cargo(
            tmp.path(),
            &[
                ("callgate", &callgate),
                ("callgate-schema-worker", &worker),
                ("callgate-typecheck", &checker(tmp.path())),
            ],
            &[],
        );
        assert_eq!(
            build_binaries(&cargo, &root),
            Ok(Built {
                callgate,
                schema_worker: worker,
                typecheck: checker(tmp.path()),
            })
        );
    }

    #[test]
    fn ops_631_a_build_that_names_no_schema_worker_runs_nothing() {
        let tmp = tempfile::tempdir().expect("dir");
        let root = repository(tmp.path(), true);
        let callgate = tmp.path().join("elsewhere/debug/callgate");
        let worker = tmp.path().join("elsewhere/debug/callgate-schema-worker");
        let cargo = fake_cargo(
            tmp.path(),
            &[
                ("callgate", &callgate),
                ("callgate-schema-worker", &worker),
                ("callgate-typecheck", &checker(tmp.path())),
            ],
            &["callgate-schema-worker"],
        );
        let error = build_binaries(&cargo, &root).expect_err("no worker named");
        assert!(error.contains("callgate-schema-worker"), "{error}");
    }

    #[test]
    fn ben_001_661_a_build_that_names_no_type_checker_runs_nothing() {
        // #661: without its checker `serve` runs scripts unchecked, so a
        // build whose messages name no `callgate-typecheck` is an error, as
        // one that names no schema worker is.
        let tmp = tempfile::tempdir().expect("dir");
        let root = repository(tmp.path(), true);
        let callgate = tmp.path().join("elsewhere/debug/callgate");
        let worker = tmp.path().join("elsewhere/debug/callgate-schema-worker");
        let cargo = fake_cargo(
            tmp.path(),
            &[
                ("callgate", &callgate),
                ("callgate-schema-worker", &worker),
                ("callgate-typecheck", &checker(tmp.path())),
            ],
            &["callgate-typecheck"],
        );
        let error = build_binaries(&cargo, &root).expect_err("no checker named");
        assert!(error.contains("callgate-typecheck"), "{error}");
    }

    #[test]
    fn ops_631_the_suites_commands_run_with_the_built_schema_worker() {
        // Both commands the suite runs (`tools list` and `tools accept` to
        // pin, then `serve`) get CALLGATE_SCHEMA_WORKER set to the worker
        // the build made, so `serve` does not look beside `callgate`.
        let tmp = tempfile::tempdir().expect("dir");
        let dir = tmp.path().join("serve");
        std::fs::create_dir_all(&dir).expect("dir");
        let seen = tmp.path().join("seen");
        let callgate = tmp.path().join("bin/callgate");
        executable(
            &callgate,
            &format!(
                "#!/bin/sh\nprintf '%s %s %s\\n' \"$1\" \"${{CALLGATE_SCHEMA_WORKER:-unset}}\" \"${{CALLGATE_TYPECHECK:-unset}}\" >> '{seen}'\n\
                 if [ \"$1\" = serve ]; then echo 'listening http://127.0.0.1:9/mcp'; exec sleep 30; fi\n",
                seen = seen.display()
            ),
        );
        let built = Built {
            callgate,
            schema_worker: tmp.path().join("built-worker/callgate-schema-worker"),
            typecheck: tmp.path().join("built-worker/callgate-typecheck"),
        };
        pin_every_tool(&built, &dir).expect("pinned");
        let mut serve = Serve::start(&built, &dir).expect("started");
        serve.stop();
        let worker = built.schema_worker.display().to_string();
        let checker = built.typecheck.display().to_string();
        let lines: Vec<String> = std::fs::read_to_string(&seen)
            .expect("the commands ran")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            lines,
            [
                format!("tools {worker} {checker}"),
                format!("tools {worker} {checker}"),
                format!("serve {worker} {checker}"),
            ],
        );
    }

    #[test]
    fn exe_003_callgate_runs_with_the_callers_tmpdir_and_no_other_variable() {
        // The suite clears callgate's environment; the caller's TMPDIR is
        // handed on, so the workers `serve` starts keep their scratch where
        // `cargo xtask ci` checks it (#738), and none is set without one.
        let tmp = tempfile::tempdir().expect("dir");
        let built = Built {
            callgate: tmp.path().join("bin/callgate"),
            schema_worker: tmp.path().join("bin/callgate-schema-worker"),
            typecheck: tmp.path().join("bin/callgate-typecheck"),
        };
        let set = |tmpdir: Option<&str>| -> Vec<(String, String)> {
            callgate_with_tmpdir(&built, tmp.path(), tmpdir.map(Into::into))
                .get_envs()
                .filter_map(|(key, value)| {
                    Some((key.to_str()?.to_owned(), value?.to_str()?.to_owned()))
                })
                .filter(|(key, _)| key != "PATH")
                .collect()
        };
        let home = tmp.path().display().to_string();
        let worker = built.schema_worker.display().to_string();
        let checker = built.typecheck.display().to_string();
        let mut given = set(Some("/run-tmp"));
        given.sort();
        assert_eq!(
            given,
            [
                ("CALLGATE_SCHEMA_WORKER".to_owned(), worker.clone()),
                ("CALLGATE_TYPECHECK".to_owned(), checker.clone()),
                ("HOME".to_owned(), home.clone()),
                ("TMPDIR".to_owned(), "/run-tmp".to_owned()),
            ]
        );
        let mut none = set(None);
        none.sort();
        assert_eq!(
            none,
            [
                ("CALLGATE_SCHEMA_WORKER".to_owned(), worker),
                ("CALLGATE_TYPECHECK".to_owned(), checker),
                ("HOME".to_owned(), home),
            ]
        );
    }
}
