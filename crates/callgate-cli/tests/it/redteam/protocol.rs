//! TRU-002, protocol abuse through `callgate serve` (threat model A3, "a
//! compromised worker"; B1/B2 "Script exploits the host-side bridge"): a
//! worker that keeps talking after its run is done. The worker-channel
//! cases (oversized prefixes, invalid JSON, unknown types) are in
//! callgate-exec's `redteam::protocol`.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::json;

use super::common::{Project, call, server};

/// `callgate-worker` processes below `root` that are not zombies, and the
/// zombies.
fn workers(root: u32) -> (BTreeSet<u32>, BTreeSet<u32>) {
    let out = std::process::Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,stat=,comm="])
        .output()
        .expect("run ps");
    let rows: Vec<(u32, u32, String, String)> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let pid = parts.next()?.parse().ok()?;
            let ppid = parts.next()?.parse().ok()?;
            let stat = parts.next()?.to_owned();
            Some((pid, ppid, stat, parts.collect::<Vec<_>>().join(" ")))
        })
        .collect();
    let mut below = BTreeSet::from([root]);
    let mut grew = true;
    while grew {
        grew = false;
        for (pid, ppid, _, _) in &rows {
            if below.contains(ppid) && below.insert(*pid) {
                grew = true;
            }
        }
    }
    let mut live = BTreeSet::new();
    let mut zombies = BTreeSet::new();
    for (pid, _, stat, comm) in &rows {
        if *pid != root && below.contains(pid) && comm.ends_with("callgate-worker") {
            if stat.starts_with('Z') {
                zombies.insert(*pid);
            } else {
                live.insert(*pid);
            }
        }
    }
    (live, zombies)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_protocol_a_call_after_done_reaches_no_server_and_spoils_no_run() {
    // Every worker is the testkit's fake one, scripted to finish each run
    // with `done` and send a `call` after it anyway, in the same write: the
    // host has both when it reads the first, however slow the machine
    // (#784). A `call` that comes only after the next `start` is that run's,
    // which the threat model states as the limit. More runs than the pool has
    // workers: every one answers as its `done` said, none is spoiled by an
    // earlier worker's stray message, the stray calls never reach `svc`, and
    // the workers that sent them do not pile up.
    let project = Project::new();
    let svc = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "svc",
                    "tools": [{"name": "ping", "description": "Answers pong.",
                               "inputSchema": {"type": "object"}}]})
            .to_string(),
        )
        .expect("svc"),
    );
    project.config(
        "code",
        &format!(
            "{}\n[[rule]]\nid      = \"svc\"\ntools   = [\"svc.ping\"]\nverdict = \"allow\"\n",
            server("svc", &svc, "")
        ),
    );
    let worker = callgate_testkit::fake_worker::install_scripted(
        project.path(),
        &[
            json!({"together": [
                {"type": "done", "output": "finished\n", "value": null,
                 "stats": {"duration_ms": 0, "calls": 0, "peak_memory_bytes": 0}},
                {"type": "call", "seq": 1, "tool": "svc.ping", "arguments": {},
                 "position": {"line": 1, "column": 1}},
            ]}),
            json!({"end": true}),
        ],
    );
    let serve = project
        .serve(
            &[],
            &[("CALLGATE_WORKER", &worker.display().to_string())],
            None,
        )
        .await;
    let pool = std::thread::available_parallelism().map_or(1, usize::from);
    let mut wrong = Vec::new();
    for n in 0..(2 * pool + 1) {
        let answer = call(
            &serve.client,
            "execute_code",
            json!({"code": format!("run {n}")}),
        )
        .await;
        if answer["isError"] == json!(true) || !answer.to_string().contains("finished") {
            wrong.push(format!("run {n}: {answer}"));
        }
    }
    // Time for the host to see the stray calls and end those workers.
    let settled = Instant::now() + Duration::from_secs(5);
    let (live, zombies) = loop {
        let (live, zombies) = workers(serve.pid);
        if (live.len() <= pool && zombies.is_empty()) || Instant::now() > settled {
            break (live, zombies);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    serve.stop().await;

    assert!(
        wrong.is_empty(),
        "runs spoiled by an earlier worker:\n{}",
        wrong.join("\n")
    );
    let pings = svc
        .requests()
        .iter()
        .filter(|r| r.method == "tools/call")
        .count();
    assert_eq!(pings, 0, "a call sent after `done` reached the server");
    assert!(
        live.len() <= pool && zombies.is_empty(),
        "workers pile up: {} live (pool {pool}), zombies {zombies:?}",
        live.len()
    );
}
