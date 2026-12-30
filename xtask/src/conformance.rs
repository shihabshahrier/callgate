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

/// The Node.js major the suite needs: the highest `engines.node` floor of
/// the packages `tests/mcp-conformance/package-lock.json`'s root entry
/// depends on (the everything server 2.1.0 asks for `>=24`). The xtask
/// refuses an older Node before it installs anything, and `ci.yml`'s build
/// job installs this major; a row ties each of the two to the other and to
/// the lock (ruling 8207453084 on #748).
const NODE_MAJOR: u32 = 24;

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
    let node = which("node")?;
    install(&suite, &node, &mut Command::new("npm"))?;
    let built = build_binaries(Path::new(env!("CARGO")), root)?;

    let work = root.join("target/mcp-conformance");
    let config_dir = work.join("serve");
    std::fs::create_dir_all(&config_dir).map_err(|e| format!("{}: {e}", config_dir.display()))?;
    let everything =
        suite.join("node_modules/@modelcontextprotocol/server-everything/dist/index.js");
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

/// Installs the suite in `suite` with `npm` (`npm ci`, no install
/// scripts), once `node` is at least [`NODE_MAJOR`]: a suite whose own
/// packages say they do not support the Node it runs on has not looked, and
/// `npm ci` only warns. An older Node, or one whose version does not read,
/// stops here with one line, before anything is installed or started.
fn install(suite: &Path, node: &Path, npm: &mut Command) -> Result<(), String> {
    let output = Command::new(node)
        .arg("--version")
        .output()
        .map_err(|e| format!("{} --version: {e}", node.display()))?;
    node_new_enough(&String::from_utf8_lossy(&output.stdout))?;
    step(
        npm.args(["ci", "--ignore-scripts", "--no-audit", "--no-fund"])
            .current_dir(suite),
        "npm ci in tests/mcp-conformance",
    )
}

/// Whether `version`, what `node --version` prints (`v24.1.0`), has a major
/// of at least [`NODE_MAJOR`]; else the line that says what was found and
/// what is needed.
fn node_new_enough(version: &str) -> Result<(), String> {
    let found = version.trim();
    let major = found
        .strip_prefix('v')
        .and_then(|rest| rest.split('.').next())
        .and_then(|major| major.parse::<u32>().ok());
    match major {
        Some(major) if major >= NODE_MAJOR => Ok(()),
        Some(_) => Err(format!(
            "Node.js {found} is older than the {NODE_MAJOR} the suite's packages need \
             (tests/mcp-conformance/package-lock.json); install Node.js {NODE_MAJOR} or later"
        )),
        None => Err(format!(
            "`node --version` printed {found:?}, not a version; Node.js {NODE_MAJOR} or later \
             is needed"
        )),
    }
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
        .ok_or_else(|| {
            format!("{program} is not on PATH (Node.js {NODE_MAJOR} or later is needed)")
        })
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

    /// A Node stand-in that prints `version` for `--version`, and an npm
    /// stand-in that leaves `npm-ran` in `dir` when it runs.
    fn node_and_npm(dir: &Path, version: &str) -> (PathBuf, PathBuf) {
        let node = dir.join("bin/node");
        executable(&node, &format!("#!/bin/sh\necho '{version}'\n"));
        let npm = dir.join("bin/npm");
        let ran = dir.join("npm-ran");
        executable(&npm, &format!("#!/bin/sh\ntouch '{}'\n", ran.display()));
        (node, npm)
    }

    #[test]
    fn exp_001_an_older_node_stops_the_suite_before_npm_ci_installs_anything() {
        let tmp = tempfile::tempdir().expect("dir");
        let (node, npm) = node_and_npm(tmp.path(), "v22.23.3");
        let error = install(tmp.path(), &node, &mut Command::new(&npm)).expect_err("too old");
        assert_eq!(
            error,
            "Node.js v22.23.3 is older than the 24 the suite's packages need \
             (tests/mcp-conformance/package-lock.json); install Node.js 24 or later"
        );
        assert!(
            !tmp.path().join("npm-ran").exists(),
            "npm ci ran on an older Node"
        );
    }

    #[test]
    fn exp_001_the_node_the_suite_needs_goes_on_to_npm_ci() {
        let tmp = tempfile::tempdir().expect("dir");
        let (node, npm) = node_and_npm(tmp.path(), "v24.0.0");
        install(tmp.path(), &node, &mut Command::new(&npm)).expect("new enough");
        assert!(tmp.path().join("npm-ran").exists(), "npm ci did not run");
    }

    #[test]
    fn exp_001_a_node_version_is_its_major_against_the_floor() {
        for version in ["v24.0.0", "v24.11.1\n", "v25.2.0"] {
            assert_eq!(node_new_enough(version), Ok(()), "{version:?}");
        }
        for version in ["v23.11.0", "v20.19.5", "v9.0.0"] {
            assert!(
                node_new_enough(version)
                    .expect_err(version)
                    .contains("is older than the 24"),
                "{version:?}"
            );
        }
        for version in ["", "24.1.0", "vx.1.0", "node"] {
            assert!(
                node_new_enough(version)
                    .expect_err(version)
                    .contains("not a version"),
                "{version:?}"
            );
        }
    }

    /// The major an `engines.node` of a form this reads asks for at least:
    /// `>=N`, `>=N.0` or `>=N.0.0`. Any other form is an error, so a lock
    /// whose packages start to ask for something else is read again by a
    /// person, not skipped.
    fn engines_floor(range: &str) -> Result<u32, String> {
        let floor = range
            .strip_prefix(">=")
            .map(|rest| rest.trim_end_matches(".0.0").trim_end_matches(".0"))
            .filter(|major| !major.is_empty() && major.bytes().all(|b| b.is_ascii_digit()));
        floor
            .and_then(|major| major.parse().ok())
            .ok_or_else(|| format!("an engines.node of a form this row does not read: {range:?}"))
    }

    /// Each package `lock`'s root entry depends on, with the major its
    /// `engines.node` asks for (`None` when it states none).
    fn root_floors(lock: &serde_json::Value) -> Result<Vec<(String, Option<u32>)>, String> {
        let packages = &lock["packages"];
        let root = &packages[""];
        let mut floors = Vec::new();
        for kind in ["dependencies", "devDependencies", "optionalDependencies"] {
            let Some(names) = root[kind].as_object() else {
                continue;
            };
            for name in names.keys() {
                let entry = &packages[format!("node_modules/{name}")];
                if !entry.is_object() {
                    return Err(format!("the lock has no entry for {name}"));
                }
                let floor = match &entry["engines"]["node"] {
                    serde_json::Value::Null => None,
                    serde_json::Value::String(range) => Some(engines_floor(range)?),
                    other => return Err(format!("{name}'s engines.node is {other}")),
                };
                floors.push((name.clone(), floor));
            }
        }
        Ok(floors)
    }

    /// Whether `floors` ask for no more than [`NODE_MAJOR`], and one asks
    /// for exactly it.
    fn floors_fit(floors: &[(String, Option<u32>)]) -> Result<(), String> {
        if let Some((name, floor)) = floors
            .iter()
            .find(|(_, floor)| floor.is_some_and(|floor| floor > NODE_MAJOR))
        {
            return Err(format!(
                "{name} asks for Node {floor:?}, more than {NODE_MAJOR}"
            ));
        }
        if !floors.iter().any(|(_, floor)| *floor == Some(NODE_MAJOR)) {
            return Err(format!("no package asks for Node {NODE_MAJOR}: {floors:?}"));
        }
        Ok(())
    }

    #[test]
    fn exp_001_the_node_floor_is_the_highest_the_locks_root_packages_ask_for() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../tests/mcp-conformance/package-lock.json");
        let lock: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read the lock"))
                .expect("the lock is JSON");
        let floors = root_floors(&lock).expect("every root package's engines.node reads");
        assert!(
            !floors.is_empty(),
            "the lock's root entry depends on nothing"
        );
        assert_eq!(floors_fit(&floors), Ok(()));
    }

    #[test]
    fn exp_001_a_root_package_asking_for_more_or_in_another_form_fails_the_tie() {
        let lock = |range: &str| {
            serde_json::json!({"packages": {
                "": {"devDependencies": {"a": "1.0.0", "b": "1.0.0"}},
                "node_modules/a": {"engines": {"node": ">=24"}},
                "node_modules/b": {"engines": {"node": range}},
            }})
        };
        let more = root_floors(&lock(">=26")).expect("reads");
        assert!(
            floors_fit(&more)
                .expect_err("asks for more")
                .contains("b asks for Node Some(26)")
        );
        for range in ["^24", ">=24.1", ">= 24", ">=22 || >=24", "*"] {
            assert!(root_floors(&lock(range)).is_err(), "{range:?} was read");
        }
        assert_eq!(engines_floor(">=24.0.0"), Ok(24));
        let fewer = root_floors(&lock(">=20")).expect("reads");
        assert_eq!(floors_fit(&fewer), Ok(()));
    }

    /// The lines of `ci.yml`'s `build` job.
    fn build_job(ci: &str) -> Vec<&str> {
        let mut lines = ci.lines().skip_while(|line| *line != "  build:");
        let mut job = vec![lines.next().expect("ci.yml has a build job")];
        job.extend(lines.take_while(|line| {
            line.is_empty() || line.starts_with("   ") || line.trim_start().starts_with('#')
        }));
        job
    }

    #[test]
    fn exp_001_the_build_job_installs_the_node_the_suite_needs_before_the_suite() {
        let ci = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/ci.yml"),
        )
        .expect("read ci.yml");
        let job = build_job(&ci);
        let setup = job
            .iter()
            .position(|line| line.trim_start().starts_with("- uses: actions/setup-node@"))
            .expect("the build job sets up Node");
        let pinned = job[setup].trim_start()["- uses: actions/setup-node@".len()..]
            .split(' ')
            .next()
            .expect("a revision");
        assert!(
            pinned.len() == 40 && pinned.bytes().all(|b| b.is_ascii_hexdigit()),
            "setup-node is pinned by a full commit SHA: {pinned}"
        );
        let suite = job
            .iter()
            .position(|line| line.trim() == "run: cargo xtask mcp-conformance")
            .expect("the build job runs the suite");
        assert!(setup < suite, "Node is set up after the suite runs");
        // The step's own lines: up to the next step.
        let step: Vec<&str> = job[setup + 1..]
            .iter()
            .take_while(|line| !line.trim_start().starts_with("- "))
            .map(|line| line.trim())
            .collect();
        assert!(
            step.contains(&format!("node-version: {NODE_MAJOR}").as_str()),
            "{step:?}"
        );
        assert!(step.contains(&"package-manager-cache: false"), "{step:?}");
        assert!(
            !step.iter().any(|line| line.starts_with("cache:")),
            "{step:?}"
        );
    }
}
