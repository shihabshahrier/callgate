//! TRU-004 (#538): publishing waits for the whole `ci.yml` run of the commit's
//! push to `main` (section 8 of the ruling 8214110399). `cargo xtask release
//! wait-ci` asks GitHub through `gh`; here a stand-in `gh` answers.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const REPOSITORY: &str = "o/callgate";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn run_of(status: &str, conclusion: Value) -> Value {
    json!({
        "id": 7, "path": ".github/workflows/ci.yml", "event": "push",
        "head_sha": COMMIT, "head_branch": "main",
        "repository": {"full_name": REPOSITORY},
        "head_repository": {"full_name": REPOSITORY},
        "status": status, "conclusion": conclusion,
    })
}

fn answer(runs: &[Value]) -> String {
    json!({"total_count": runs.len(), "workflow_runs": runs}).to_string()
}

struct Waited {
    code: Option<i32>,
    said: String,
    asked: Vec<String>,
    took: Duration,
}

/// Runs the wait with a `gh` that gives `answers` in turn, the last again and
/// again. An answer of `!` is a failure of `gh`.
fn wait(answers: &[String], seconds: &str) -> Waited {
    let dir = tempfile::tempdir().expect("a directory");
    let at = |name: &str| dir.path().join(name);
    for (n, answer) in answers.iter().enumerate() {
        fs::write(at(&format!("answer.{n}")), answer).expect("write");
    }
    let gh = format!(
        "#!/bin/sh\ncd '{}' || exit 9\necho \"$*\" >> asked\n\
         n=$(($(wc -l < asked) - 1)); [ -e answer.$n ] || n={}\n\
         [ \"$(cat answer.$n)\" = '!' ] && exit 1\ncat answer.$n\n",
        dir.path().display(),
        answers.len() - 1,
    );
    fs::write(at("gh"), gh).expect("write");
    fs::set_permissions(at("gh"), fs::Permissions::from_mode(0o755)).expect("chmod");
    let path = format!(
        "{}:{}",
        dir.path().display(),
        std::env::var("PATH").expect("PATH")
    );
    let start = Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args([
            "release",
            "wait-ci",
            "--repository",
            REPOSITORY,
            "--commit",
            COMMIT,
        ])
        .args(["--seconds", seconds, "--every", "1"])
        .env("PATH", path)
        .output()
        .expect("run xtask");
    Waited {
        code: output.status.code(),
        said: String::from_utf8_lossy(&output.stderr).into_owned(),
        asked: fs::read_to_string(at("asked"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect(),
        took: start.elapsed(),
    }
}

#[test]
fn tru_004_a_green_run_of_the_commit_lets_it_publish() {
    let green = answer(&[run_of("completed", json!("success"))]);
    let waited = wait(&[green], "30");
    assert_eq!(waited.code, Some(0), "{}", waited.said);
    let asked = &waited.asked[0];
    for part in [
        "repos/o/callgate/actions/workflows/ci.yml/runs?",
        "event=push",
        COMMIT,
    ] {
        assert!(asked.contains(part), "{part} in {asked}");
    }
}

#[test]
fn tru_004_a_run_that_is_not_there_yet_or_still_going_is_waited_for() {
    let answers = [
        answer(&[]),
        // One question that fails is asked again: it is not an answer.
        "!".to_owned(),
        answer(&[run_of("queued", json!(null))]),
        answer(&[run_of("in_progress", json!(null))]),
        answer(&[run_of("completed", json!("success"))]),
    ];
    let waited = wait(&answers, "60");
    assert_eq!(waited.code, Some(0), "{}", waited.said);
    assert_eq!(waited.asked.len(), 5);
}

#[test]
fn tru_004_a_run_that_ended_otherwise_stops_the_release_at_once() {
    for conclusion in [
        "failure",
        "cancelled",
        "skipped",
        "neutral",
        "timed_out",
        "stale",
        "new",
    ] {
        let waited = wait(&[answer(&[run_of("completed", json!(conclusion))])], "60");
        assert_eq!(waited.code, Some(1), "{conclusion}");
        assert!(waited.said.contains(conclusion), "{}", waited.said);
        assert_eq!(waited.asked.len(), 1, "{conclusion}");
    }
    let waited = wait(&[answer(&[run_of("completed", json!(null))])], "60");
    assert_eq!(waited.code, Some(1));
    // Two runs of one push: every one has to be green.
    let both = [
        run_of("completed", json!("success")),
        run_of("completed", json!("failure")),
    ];
    assert_eq!(wait(&[answer(&both)], "60").code, Some(1));
}

/// Never green by default: at the bound the release stops.
#[test]
fn tru_004_a_wait_that_ends_with_no_answer_stops_the_release() {
    let mut endless = vec![
        answer(&[]),
        answer(&[run_of("in_progress", json!(null))]),
        // A status that is no known one is not an end.
        answer(&[run_of("done", json!("success"))]),
        "!".to_owned(),
        String::new(),
        "{".to_owned(),
        "[]".to_owned(),
        r#"{"message": "Not Found"}"#.to_owned(),
        // More than this answer shows.
        json!({"total_count": 2, "workflow_runs": [run_of("completed", json!("success"))]})
            .to_string(),
    ];
    // A run of something else is not this commit's CI, whatever it says.
    for (key, other) in [
        ("path", json!(".github/workflows/other.yml")),
        ("event", json!("workflow_dispatch")),
        ("event", json!("pull_request")),
        ("head_sha", json!("f".repeat(40))),
        ("head_branch", json!("x")),
        ("repository", json!({"full_name": "x/callgate"})),
        ("head_repository", json!({"full_name": "x/callgate"})),
    ] {
        let mut run = run_of("completed", json!("success"));
        run[key] = other;
        endless.push(answer(&[run]));
    }
    std::thread::scope(|scope| {
        for text in &endless {
            scope.spawn(move || {
                let waited = wait(std::slice::from_ref(text), "3");
                assert_eq!(waited.code, Some(1), "{text}: {}", waited.said);
                assert!(waited.asked.len() > 1, "{text}: asked once");
                assert!(
                    waited.took < Duration::from_secs(20),
                    "{text}: {:?}",
                    waited.took
                );
            });
        }
    });
}
