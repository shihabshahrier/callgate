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

/// A job of the run `run_of` gives.
fn job(name: &str, status: &str, conclusion: Value) -> Value {
    json!({
        "run_id": 7, "head_sha": COMMIT, "name": name,
        "status": status, "conclusion": conclusion,
    })
}

fn green(name: &str) -> Value {
    job(name, "completed", json!("success"))
}

fn jobs(all: &[Value]) -> String {
    json!({"total_count": all.len(), "jobs": all}).to_string()
}

struct Waited {
    code: Option<i32>,
    said: String,
    /// The questions for the runs, and those for a run's jobs.
    asked: Vec<String>,
    asked_jobs: Vec<String>,
    took: Duration,
}

/// Runs the wait with a `gh` that gives `answers` in turn, the last again and
/// again, and says that each job of a run is green. An answer of `!` is a
/// failure of `gh`.
fn wait(answers: &[String], seconds: &str) -> Waited {
    wait_with_jobs(answers, &[jobs(&[green("build"), green("pass")])], seconds)
}

/// The same, with a run whose job list is each of `lists` in turn.
fn wait_with_jobs(answers: &[String], lists: &[String], seconds: &str) -> Waited {
    let dir = tempfile::tempdir().expect("a directory");
    let at = |name: &str| dir.path().join(name);
    for (kind, all) in [("runs", answers), ("jobs", lists)] {
        for (n, answer) in all.iter().enumerate() {
            fs::write(at(&format!("{kind}.{n}")), answer).expect("write");
        }
    }
    let gh = format!(
        "#!/bin/sh\ncd '{}' || exit 9\n\
         case \"$*\" in */actions/runs/*/jobs*) k=jobs l={} ;; *) k=runs l={} ;; esac\n\
         echo \"$*\" >> asked.$k\n\
         n=$(($(wc -l < asked.$k) - 1)); [ -e $k.$n ] || n=$l\n\
         [ \"$(cat $k.$n)\" = '!' ] && exit 1\ncat $k.$n\n",
        dir.path().display(),
        lists.len() - 1,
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
    let asked = |kind: &str| {
        fs::read_to_string(at(&format!("asked.{kind}")))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    };
    Waited {
        code: output.status.code(),
        said: String::from_utf8_lossy(&output.stderr).into_owned(),
        asked: asked("runs"),
        asked_jobs: asked("jobs"),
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

/// Finding 8215633815: GitHub calls a run green when a job of it was skipped,
/// so each job of the run is looked at, whatever its name.
#[test]
fn tru_004_a_green_run_with_every_job_green_lets_it_publish() {
    let run = answer(&[run_of("completed", json!("success"))]);
    let list = jobs(&[green("build"), green("a job added later"), green("pass")]);
    let waited = wait_with_jobs(&[run], &[list], "30");
    assert_eq!(waited.code, Some(0), "{}", waited.said);
    assert_eq!(waited.asked_jobs.len(), 1, "{:?}", waited.asked_jobs);
    for part in ["repos/o/callgate/actions/runs/7/jobs?", "filter=latest"] {
        let asked = &waited.asked_jobs[0];
        assert!(asked.contains(part), "{part} in {asked}");
    }
}

#[test]
fn tru_004_a_green_run_with_a_job_that_is_not_green_stops_the_release_at_once() {
    let run = answer(&[run_of("completed", json!("success"))]);
    for conclusion in [
        json!("skipped"),
        json!("cancelled"),
        json!("neutral"),
        json!("failure"),
        json!("new"),
        json!(null),
    ] {
        // One still going does not hide it, and neither does its place.
        let mut all = vec![
            job("test (macos-15)", "completed", conclusion.clone()),
            job("build", "in_progress", json!(null)),
            green("pass"),
        ];
        for _ in 0..all.len() {
            all.rotate_left(1);
            let waited = wait_with_jobs(std::slice::from_ref(&run), &[jobs(&all)], "60");
            assert_eq!(waited.code, Some(1), "{conclusion}: {}", waited.said);
            assert!(waited.said.contains("test (macos-15)"), "{}", waited.said);
            assert!(
                waited
                    .said
                    .contains(conclusion.as_str().unwrap_or("no conclusion")),
                "{}",
                waited.said
            );
            assert_eq!(waited.asked.len(), 1, "{conclusion}");
        }
    }
    // Of two green runs of one push, the jobs of each count.
    let mut other = run_of("completed", json!("success"));
    other["id"] = json!(8);
    let runs = answer(&[run_of("completed", json!("success")), other]);
    let mut skipped = job("build", "completed", json!("skipped"));
    skipped["run_id"] = json!(8);
    let lists = [jobs(&[green("build")]), jobs(&[skipped])];
    let waited = wait_with_jobs(&[runs], &lists, "60");
    assert_eq!(waited.code, Some(1), "{}", waited.said);
    assert!(waited.asked_jobs[1].contains("/runs/8/jobs?"));
}

#[test]
fn tru_004_a_job_still_going_or_a_list_cut_short_is_waited_for() {
    let run = answer(&[run_of("completed", json!("success"))]);
    let short = json!({"total_count": 2, "jobs": [green("build")]}).to_string();
    let lists = [
        "!".to_owned(),
        jobs(&[green("build"), job("pass", "queued", json!(null))]),
        short,
        jobs(&[green("build"), green("pass")]),
    ];
    let waited = wait_with_jobs(&[run], &lists, "60");
    assert_eq!(waited.code, Some(0), "{}", waited.said);
    assert_eq!(waited.asked_jobs.len(), lists.len());
}

/// No list of jobs that says it is whole, and all green, by the bound: stop.
#[test]
fn tru_004_a_green_run_whose_jobs_cannot_be_read_stops_the_release() {
    let of_another = |key: &str, value: Value| {
        let mut one = green("build");
        one[key] = value;
        jobs(&[one, green("pass")])
    };
    let lists = [
        json!({"total_count": 2, "jobs": [green("build")]}).to_string(),
        json!({"jobs": [green("build")]}).to_string(),
        json!({"total_count": 1}).to_string(),
        jobs(&[]),
        jobs(&[job("build", "in_progress", json!(null))]),
        jobs(&[job("build", "done", json!("success"))]),
        of_another("run_id", json!(8)),
        of_another("head_sha", json!("f".repeat(40))),
        "!".to_owned(),
        "{".to_owned(),
    ];
    let run = answer(&[run_of("completed", json!("success"))]);
    let mut nameless = run_of("completed", json!("success"));
    nameless["id"] = json!(null);
    let nameless = answer(&[nameless]);
    let whole = jobs(&[green("build")]);
    let cases = lists
        .iter()
        .map(|list| (&run, list))
        .chain([(&nameless, &whole)]);
    std::thread::scope(|scope| {
        for (run, list) in cases {
            scope.spawn(move || {
                let waited =
                    wait_with_jobs(std::slice::from_ref(run), std::slice::from_ref(list), "3");
                assert_eq!(waited.code, Some(1), "{list}: {}", waited.said);
                assert!(waited.asked.len() > 1, "{list}: asked once");
            });
        }
    });
}
