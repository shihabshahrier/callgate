//! `release wait-ci`: nothing is published from a commit whose own CI on
//! `main` has not passed, all of it (section 8 of 8214110399 on #538).

use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{Answer, MAIN};

const WORKFLOW: &str = "ci.yml";

/// What GitHub says of the commit's CI.
enum Seen {
    Passed,
    /// It ended, and did not pass: no later answer changes that.
    Ended(String),
    /// Not there, still going, or an answer that says neither.
    NotYet(String),
}

/// Asks every `every` for the `ci.yml` run of the push of `commit` to `main`
/// of `repository`, for at most `within`. Only a run that ended in success,
/// with every job of it, is a yes: at the bound, whatever the reason, the
/// release stops.
pub fn wait(repository: &str, commit: &str, within: Duration, every: Duration) -> Answer {
    let start = Instant::now();
    loop {
        let why = match seen(repository, commit) {
            Seen::Passed => {
                eprintln!("{WORKFLOW} passed on {commit}");
                return Ok(String::new());
            }
            Seen::Ended(why) => return Err(format!("{why}, so nothing is published")),
            Seen::NotYet(why) => why,
        };
        eprintln!("{why}");
        if start.elapsed() + every > within {
            return Err(format!(
                "{WORKFLOW} has not passed on {commit} in {} s ({why}), so nothing is published",
                within.as_secs()
            ));
        }
        thread::sleep(every);
    }
}

fn ask(query: &str) -> Result<Value, String> {
    let output = Command::new("gh")
        .args(["api", "--method", "GET", query])
        .output()
        .map_err(|error| format!("cannot run gh: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "gh failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("the answer does not parse: {error}"))
}

fn seen(repository: &str, commit: &str) -> Seen {
    let answer = match ask(&format!(
        "repos/{repository}/actions/workflows/{WORKFLOW}/runs\
         ?event=push&branch=main&head_sha={commit}&per_page=100"
    )) {
        Ok(answer) => answer,
        Err(why) => return Seen::NotYet(why),
    };
    let Some(all) = answer["workflow_runs"].as_array() else {
        return Seen::NotYet("the answer lists no runs".to_owned());
    };
    if answer["total_count"].as_u64() != Some(all.len() as u64) {
        return Seen::NotYet("the answer does not hold every run".to_owned());
    }
    let ours: Vec<&Value> = all
        .iter()
        .filter(|run| is_ours(run, repository, commit))
        .collect();
    let mut going = ours
        .is_empty()
        .then(|| format!("{WORKFLOW} has no run for the push of {commit}"));
    for run in ours {
        let (status, conclusion) = (run["status"].as_str(), run["conclusion"].as_str());
        match (status, conclusion) {
            (Some("completed"), Some("success")) => match jobs(run, repository, commit) {
                Seen::Passed => {}
                Seen::NotYet(why) => going = Some(why),
                ended @ Seen::Ended(_) => return ended,
            },
            (Some("completed"), other) => {
                let other = other.unwrap_or("no conclusion");
                return Seen::Ended(format!("{WORKFLOW} ended in {other} on {commit}"));
            }
            (other, _) => {
                let other = other.unwrap_or("unknown");
                going = Some(format!("{WORKFLOW} is {other} on {commit}"));
            }
        }
    }
    going.map_or(Seen::Passed, Seen::NotYet)
}

/// The jobs of a green run, in its newest attempt. GitHub calls a run green
/// when each job of it succeeded or was skipped, and a job that did not run
/// has shown nothing: every one has to have succeeded, whatever its name.
fn jobs(run: &Value, repository: &str, commit: &str) -> Seen {
    let Some(id) = run["id"].as_u64() else {
        return Seen::NotYet("the answer gives the run no id".to_owned());
    };
    let query = format!("repos/{repository}/actions/runs/{id}/jobs?filter=latest&per_page=100");
    let answer = match ask(&query) {
        Ok(answer) => answer,
        Err(why) => return Seen::NotYet(why),
    };
    let all = answer["jobs"].as_array().map_or(&[][..], Vec::as_slice);
    if all.is_empty() || answer["total_count"].as_u64() != Some(all.len() as u64) {
        return Seen::NotYet("the answer does not hold every job".to_owned());
    }
    if all
        .iter()
        .any(|job| job["run_id"].as_u64() != Some(id) || job["head_sha"] != commit)
    {
        return Seen::NotYet("the answer holds a job of another run".to_owned());
    }
    let mut going = None;
    for job in all {
        let name = job["name"].as_str().unwrap_or("with no name");
        match (job["status"].as_str(), job["conclusion"].as_str()) {
            (Some("completed"), Some("success")) => {}
            (Some("completed"), other) => {
                let other = other.unwrap_or("no conclusion");
                return Seen::Ended(format!(
                    "the job {name} of {WORKFLOW} ended in {other} on {commit}"
                ));
            }
            (other, _) => {
                let other = other.unwrap_or("unknown");
                going = Some(format!("the job {name} of {WORKFLOW} is {other}"));
            }
        }
    }
    going.map_or(Seen::Passed, Seen::NotYet)
}

/// A run of this repository's own workflow file, for that push to `main`. The
/// query asks for it; the answer is held to it too.
fn is_ours(run: &Value, repository: &str, commit: &str) -> bool {
    run["path"] == format!(".github/workflows/{WORKFLOW}")
        && run["event"] == "push"
        && run["head_sha"] == commit
        && MAIN.strip_prefix("refs/heads/") == run["head_branch"].as_str()
        && run["repository"]["full_name"] == repository
        && run["head_repository"]["full_name"] == repository
}
