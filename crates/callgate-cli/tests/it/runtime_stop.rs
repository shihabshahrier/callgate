//! #682: every command ends with a bounded stop of its runtime. Dropping a
//! tokio runtime waits for its threads with no limit, so a command that
//! drops one after its answer can print the answer and never exit.
//!
//! The rows run the real binary with the test hook
//! `CALLGATE_TEST_HOLD_RUNTIME=<dir>`: every runtime a command makes has a
//! thread that is held until `<dir>/go` exists, at most 120 s, and
//! `<dir>/held` says that one is. No row makes `go`, so a command that waits
//! for its runtime's threads outlives [`LIMIT`].

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{Value, json};

use crate::replay::{RESULT_KEY, Setup, record};
use crate::support::{Run, run_with_input};

/// Far under the hook's 120 s, and far over what a command takes on a
/// loaded machine.
const LIMIT: Duration = Duration::from_secs(40);

/// Runs `callgate <args>` with a thread of each of its runtimes held: the
/// run, and whether one was.
fn held(at: &Path, env: &[(&str, &str)], args: &[&str], stdin: &str) -> (Run, bool) {
    let hook = tempfile::tempdir().expect("dir");
    let dir = hook.path().display().to_string();
    let mut all = vec![("CALLGATE_TEST_HOLD_RUNTIME", dir.as_str())];
    all.extend_from_slice(env);
    let run = run_with_input(
        Command::new(env!("CARGO_BIN_EXE_callgate")).args(args),
        at,
        at,
        &all,
        stdin,
        LIMIT,
    );
    (run, hook.path().join("held").exists())
}

/// Whether a command's normal path makes a runtime.
const NO_RUNTIME: bool = false;
const RUNTIME: bool = true;

/// A command's normal path: its words, the rest of its arguments, its
/// stdin, the exit status of that path, and whether it makes a runtime.
///
/// `approve`, `deny`, `revoke` and `accept` name something that is not
/// there: they open the store, look it up and refuse, on the same runtime
/// and by the same end as when it is.
type Case<'a> = (&'a str, &'a [&'a str], &'a str, i32, bool);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_001_682_every_command_exits_while_a_thread_of_its_runtime_is_held() {
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print(svc.ping())\n").await;
    // The commands on approvals and grants need a channel.
    setup.write_config(
        "code",
        true,
        "",
        "[approvals]\nchannels = [\"terminal\"]\ntimeout = \"60s\"\n",
        true,
    );
    callgate_testkit::home::write_config(
        &setup.path().join("fixtures.toml"),
        "[[fixture]]\nname = \"ping\"\ntool = \"svc.ping\"\narguments = {}\n\n\
         [fixture.expect]\nverdict = \"allow\"\n",
    );
    callgate_testkit::home::write_config(
        &setup.path().join("call.json"),
        &json!({"tool": "svc.ping", "arguments": {}}).to_string(),
    );
    // The same result key as the recording's.
    let mut env = crate::approval_flows::Setup::env();
    env.push(("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY));

    // `init`, `secrets` and `bench` have a project of their own: no config
    // yet, the mock keychain, and the harness.
    let fresh = tempfile::tempdir().expect("dir");
    let svc = callgate_testkit::stdio::StdioMock::new(
        &callgate_testkit::stdio::Scenario::from_json(
            &json!({"name": "svc", "tools": [{"name": "ping", "description": "Pings.",
                    "inputSchema": {"type": "object"}}],
                    "responses": {"ping": {"text": "pong"}}})
            .to_string(),
        )
        .expect("scenario"),
    );
    callgate_testkit::home::write_config(
        &fresh.path().join(".mcp.json"),
        &json!({"mcpServers": {"svc": {
            "command": svc.program().display().to_string(),
            "args": svc.args(),
        }}})
        .to_string(),
    );
    // `bench` becomes uv: a stand-in with an exit status of its own, and a
    // harness for it to be given.
    let bin = fresh.path().join("bin");
    std::fs::create_dir(&bin).expect("bin");
    std::fs::write(bin.join("uv"), "#!/bin/sh\nexit 3\n").expect("the stand-in uv");
    std::fs::set_permissions(bin.join("uv"), std::fs::Permissions::from_mode(0o755))
        .expect("chmod");
    std::fs::create_dir(fresh.path().join("bench")).expect("bench");
    std::fs::write(
        fresh.path().join("bench/pyproject.toml"),
        "[project]\nname = \"callgate-bench\"\nversion = \"0.1.0\"\n",
    )
    .expect("pyproject.toml");
    let search = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let own = [
        ("CALLGATE_TEST_KEYCHAIN", "mock"),
        ("PATH", search.as_str()),
    ];

    let here: &[Case<'_>] = &[
        ("check", &[], "", 0, NO_RUNTIME),
        ("serve", &["--stdio"], "", 0, RUNTIME),
        ("doctor", &["--timeout", "20s"], "", 0, RUNTIME),
        ("tools list", &[], "", 0, RUNTIME),
        ("tools search", &["ping"], "", 0, RUNTIME),
        ("tools show", &["svc.ping"], "", 0, RUNTIME),
        ("tools diff", &[], "", 0, RUNTIME),
        ("tools accept", &["svc.ping"], "", 1, RUNTIME),
        ("runs list", &[], "", 0, RUNTIME),
        ("runs show", &[&run_id], "", 0, RUNTIME),
        ("runs stats", &[], "", 0, RUNTIME),
        ("replay", &[&run_id], "", 0, RUNTIME),
        ("approvals list", &[], "", 0, RUNTIME),
        ("approvals approve", &["apr_0000000001"], "", 1, RUNTIME),
        ("approvals deny", &["apr_0000000001"], "", 1, RUNTIME),
        ("approvals watch", &["--json"], "", 0, RUNTIME),
        ("grants list", &[], "", 0, RUNTIME),
        ("grants revoke", &["grt_0000000001"], "", 1, RUNTIME),
        ("policy test", &["fixtures.toml"], "", 0, RUNTIME),
        ("policy explain", &["call.json"], "", 0, RUNTIME),
    ];
    // In this order: `init` writes the config `secrets` reads.
    let there: &[Case<'_>] = &[
        ("init", &[], "", 0, RUNTIME),
        ("secrets set", &["a-682"], "a-value-for-682", 0, RUNTIME),
        ("secrets list", &[], "", 0, NO_RUNTIME),
        ("secrets rm", &["a-682"], "", 0, RUNTIME),
        ("bench run", &["round.toml"], "", 3, NO_RUNTIME),
        ("bench report", &["results"], "", 3, NO_RUNTIME),
    ];

    let mut listed: Vec<&str> = here.iter().chain(there).map(|case| case.0).collect();
    listed.sort_unstable();
    let mut offered: Vec<String> = crate::conventions::commands()
        .into_iter()
        .filter(|(_, group)| !group)
        .map(|(words, _)| words.join(" "))
        .collect();
    offered.sort_unstable();
    assert_eq!(
        listed, offered,
        "a command callgate offers has no row here: add its normal path"
    );

    let mut wrong = Vec::new();
    for (at, env, cases) in [
        (setup.path(), env.as_slice(), here),
        (fresh.path(), own.as_slice(), there),
    ] {
        for (words, rest, stdin, code, runtime) in cases {
            let args: Vec<&str> = words.split(' ').chain(rest.iter().copied()).collect();
            let (run, was_held) = held(at, env, &args, stdin);
            if run.code != Some(*code) || was_held != *runtime {
                wrong.push(format!(
                    "callgate {}: exit {:?}, not {code}; a runtime's thread held: {was_held}, \
                     not {runtime}\n{}\n{}",
                    args.join(" "),
                    run.code,
                    run.stdout,
                    run.stderr
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n---\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_682_replay_exits_after_its_answer_while_a_thread_of_its_runtime_is_held() {
    let setup = Setup::new("code", true, "", "");
    let (run_id, output) = record(&setup, "print(svc.ping())\n").await;
    let env = [("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY)];
    // The answer, and a refusal: the two ends that are not a signal's.
    let (run, was_held) = held(setup.path(), &env, &["replay", &run_id, "--json"], "");
    assert!(was_held, "no thread was held: {run:?}");
    let answer: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", run.stdout, run.stderr));
    assert_eq!(answer["output"], json!(output), "{answer}");
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let (run, was_held) = held(
        setup.path(),
        &env,
        &["replay", "run_0000000001", "--json"],
        "",
    );
    assert!(was_held, "no thread was held: {run:?}");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
}

/// The one place that makes a runtime, `src/runtime.rs`, gives a type whose
/// drop is the bounded stop. A runtime made anywhere else in the command
/// line's source has tokio's own drop.
#[test]
fn dx_001_682_only_one_place_in_the_command_line_makes_a_runtime() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<PathBuf> = Vec::new();
    let mut dirs = vec![src.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("read the source") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
    }
    let makes = |text: &str| {
        [
            "new_multi_thread",
            "new_current_thread",
            "Runtime::new",
            "tokio::main",
        ]
        .iter()
        .any(|way| text.contains(way))
    };
    let mut found: Vec<String> = files
        .iter()
        .filter(|file| makes(&std::fs::read_to_string(file).expect("read")))
        .map(|file| {
            let file = file.strip_prefix(&src).expect("under src");
            file.display().to_string()
        })
        .collect();
    found.sort_unstable();
    assert_eq!(found, ["runtime.rs"]);
}
