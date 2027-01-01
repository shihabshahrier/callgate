//! CON-001 (#485): `serve` begins loading its catalog as it starts. It
//! connects to and lists every server the config allows, all at once, in
//! the background, and answers `initialize` and `tools/list` without
//! waiting for that. The first call that needs the catalog waits only for
//! what is still loading; no call is decided on a partial catalog. A
//! server that fails at the load is reported at its first call, and logged
//! at `debug` only until then. `[servers] load = "first_use"` keeps today's
//! behaviour. Stopping `serve` during the load leaves no server behind.
//!
//! Servers are test-kit stdio mocks; `list_delay_ms` (test kit) holds each
//! of a mock's `tools/list` results that long, a server slow to list. A
//! server run behind a shell wrapper leaves a `sleep <marker>` behind, as in
//! `server_processes.rs`: a mock exits by itself within 200 ms once its
//! parent is gone, so only the wrapper's child shows a server `serve` did
//! not stop.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::home::Listing;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::{assert_invalid, assert_mentions, assert_valid, callgate};

const LIMIT: Duration = Duration::from_secs(60);

/// How long a test waits for `serve`'s load to ask every server for its
/// listing: only a stop for a hang (#488's rule on #485). The property is
/// what the servers record, not how fast it happens.
const LOAD_LIMIT: Duration = Duration::from_secs(30);

/// How a server of a [`Setup`] is started.
enum Start {
    /// The mock itself, by its `command` and `args`.
    Direct,
    /// A shell wrapper that leaves `sleep <marker>` behind, then becomes
    /// the mock.
    LeavesSleep(String),
    /// The same, with SIGTERM ignored by the wrapper and what it leaves
    /// (#485, finding 2 of 8250569205): only a SIGKILL ends them.
    LeavesSleepIgnoringTerm(String),
    /// A shell wrapper that fails (exit 3) until the file of that name
    /// exists in the setup's directory, then becomes the mock: a server
    /// that cannot start until it is fixed.
    NeedsFile(&'static str),
}

/// A server for a [`Setup`]: its name, how long it holds each listing, how
/// it starts, and any more fields of its scenario (an object, or `null`).
struct Spec {
    name: &'static str,
    list_delay_ms: Option<u64>,
    start: Start,
    more: Value,
}

fn server(name: &'static str, list_delay_ms: Option<u64>) -> Spec {
    Spec {
        name,
        list_delay_ms,
        start: Start::Direct,
        more: Value::Null,
    }
}

/// [`server`] with no delay and `more` in its scenario (#848).
fn server_with(name: &'static str, more: Value) -> Spec {
    Spec {
        more,
        ..server(name, None)
    }
}

/// A marker for `sleep` that no other process uses (`server_processes.rs`
/// uses 3,100,000 and up).
fn marker(n: u32) -> String {
    format!("{}{n:02}", 4_100_000 + std::process::id())
}

/// The scenario of server `name`: one tool, `lookup`, that answers
/// "`<name>` found", with the fields of `more` (an object) added.
fn scenario(name: &str, list_delay_ms: Option<u64>, more: &Value) -> Scenario {
    let mut definition = json!({
        "name": name,
        "tools": [{"name": "lookup", "description": format!("Looks up {name} records."),
                   "inputSchema": {"type": "object"}}],
        "responses": {"lookup": {"text": format!("{name} found")}}
    });
    if let Some(ms) = list_delay_ms {
        definition["list_delay_ms"] = json!(ms);
    }
    if let Value::Object(more) = more {
        for (key, value) in more {
            definition[key] = value.clone();
        }
    }
    Scenario::from_json(&definition.to_string()).expect("a valid scenario")
}

struct Setup {
    dir: tempfile::TempDir,
    mocks: Vec<(&'static str, StdioMock)>,
}

impl Setup {
    /// `specs` in `mode`, every call allowed, with `servers_table` as the
    /// body of `[servers]` (none when empty) and `extra` (TOML) after the
    /// servers.
    fn new(mode: &str, specs: Vec<Spec>, servers_table: &str, extra: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let mut entries = String::new();
        let mut mocks = Vec::new();
        let mut wrapped: Vec<(&'static str, Scenario)> = Vec::new();
        for spec in specs {
            let scenario = scenario(spec.name, spec.list_delay_ms, &spec.more);
            let mock = StdioMock::new(&scenario);
            let quoted: Vec<String> = std::iter::once(mock.program().display().to_string())
                .chain(mock.args().iter().cloned())
                .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
                .collect();
            let prefix = match &spec.start {
                Start::Direct => None,
                Start::LeavesSleep(marker) => {
                    Some(format!("sleep {marker} < /dev/null > /dev/null 2>&1 &"))
                }
                Start::LeavesSleepIgnoringTerm(marker) => Some(format!(
                    "trap '' TERM\nsleep {marker} < /dev/null > /dev/null 2>&1 &"
                )),
                Start::NeedsFile(file) => Some(format!(
                    "[ -f '{}' ] || exit 3",
                    dir.path().join(file).display()
                )),
            };
            match prefix {
                None => entries.push_str(&format!(
                    "[server.{}]\ncommand = {:?}\nargs = {:?}\n\n",
                    spec.name,
                    mock.program().display().to_string(),
                    mock.args(),
                )),
                Some(prefix) => {
                    let script = dir.path().join(format!("{}.sh", spec.name));
                    std::fs::write(
                        &script,
                        format!("#!/bin/sh\n{prefix}\nexec {}\n", quoted.join(" ")),
                    )
                    .expect("write the wrapper");
                    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                        .expect("chmod");
                    entries.push_str(&format!(
                        "[server.{}]\ncommand = {:?}\n\n",
                        spec.name,
                        script.display().to_string()
                    ));
                    wrapped.push((spec.name, scenario));
                }
            }
            mocks.push((spec.name, mock));
        }
        let servers = if servers_table.is_empty() {
            String::new()
        } else {
            format!("[servers]\n{servers_table}\n\n")
        };
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             {servers}{entries}{extra}\n[[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        );
        // A wrapped mock's scenario is not in its entry's `args`, so the
        // test kit is given it for the lock (CON-004).
        let listings: Vec<(&str, &dyn Listing)> = wrapped
            .iter()
            .map(|(name, scenario)| (*name, scenario as &dyn Listing))
            .collect();
        callgate_testkit::home::write_config_with(
            &dir.path().join("callgate.toml"),
            &config,
            &listings,
        );
        Setup { dir, mocks }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn mock(&self, name: &str) -> &StdioMock {
        self.mocks
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, mock)| mock)
            .unwrap_or_else(|| panic!("no server {name}"))
    }

    /// `serve --stdio` with `env`, its stderr in `serve.stderr`: the child,
    /// the client, and the moment it was spawned.
    async fn serve(&self, env: &[(&str, &str)]) -> (Child, Client, Instant) {
        let dir = self.path();
        let spawned = Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(dir.join("serve.stderr")).expect("stderr file"))
            .kill_on_drop(true)
            .spawn()
            .expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let started = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await;
        match started {
            Ok(Ok(client)) => (child, client, spawned),
            Ok(Err(error)) => panic!("serve did not start ({error}): {}", self.stderr()),
            Err(_) => panic!("no handshake in time: {}", self.stderr()),
        }
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(self.path().join("serve.stderr")).unwrap_or_default()
    }

    /// The `tools/list` requests server `name` has received.
    fn listings(&self, name: &str) -> usize {
        self.requests(name, "tools/list")
    }

    /// When server `name` received each of its `tools/list` requests, in
    /// milliseconds since 1970 by its own record.
    fn listing_arrivals(&self, name: &str) -> Vec<u64> {
        self.mock(name)
            .requests()
            .iter()
            .filter(|r| r.method == "tools/list")
            .map(|r| r.received_unix_ms.expect("the record has its arrival"))
            .collect()
    }

    /// The `tools/call` requests server `name` has received.
    fn calls(&self, name: &str) -> usize {
        self.requests(name, "tools/call")
    }

    fn requests(&self, name: &str, method: &str) -> usize {
        self.mock(name)
            .requests()
            .iter()
            .filter(|r| r.method == method)
            .count()
    }

    /// The processes server `name` has had.
    fn processes(&self, name: &str) -> usize {
        self.mock(name).pids().len()
    }

    /// Waits at most `within` until every server in `names` has received a
    /// `tools/list`; whether they all did.
    async fn wait_listing(&self, names: &[&str], within: Duration) -> bool {
        let deadline = Instant::now() + within;
        loop {
            if names.iter().all(|name| self.listings(name) > 0) {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// `tool` with `arguments`: the answer as JSON.
async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
    .unwrap_or_else(|e| panic!("{tool}: {e}"));
    serde_json::to_value(answer).expect("json")
}

/// `search_tools` for "lookup": the answer, checked to find each server's
/// `lookup` in `names`.
#[track_caller]
fn assert_found(found: &Value, names: &[&str]) {
    assert_ne!(found["isError"], json!(true), "{found}");
    let text = found.to_string();
    for name in names {
        assert!(
            text.contains(&format!("{name}.lookup")),
            "{name}.lookup was not found: {found}"
        );
    }
}

/// The pids of processes whose command line holds `pattern`, after they
/// had `within` to go; then any left are killed, so a failure leaves none.
fn left_after(pattern: &str, within: Duration) -> Vec<String> {
    let deadline = Instant::now() + within;
    loop {
        let out = std::process::Command::new("pgrep")
            .args(["-f", pattern])
            .output()
            .expect("pgrep");
        let pids: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        if pids.is_empty() || Instant::now() > deadline {
            for pid in &pids {
                let _ = std::process::Command::new("kill")
                    .args(["-9", pid])
                    .status();
            }
            return pids;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether a process whose command line holds `pattern` runs.
fn running(pattern: &str) -> bool {
    std::process::Command::new("pgrep")
        .args(["-f", pattern])
        .status()
        .expect("pgrep")
        .success()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_serve_loads_the_catalog_at_start() {
    // Three servers that each hold their listing 500 ms. Before any call,
    // each is asked for its listing: `serve` loads its catalog as it starts.
    // That is shown by what the servers record, not by how fast the first
    // call is (#488's rule on #485). The first `search_tools`, sent once
    // all three were asked, finds all three and lists nothing again. A
    // server `[servers]` excludes is not started (as today).
    let setup = Setup::new(
        "code",
        vec![
            server("s1", Some(500)),
            server("s2", Some(500)),
            server("s3", Some(500)),
            server("shut", None),
        ],
        "deny = [{ name = \"shut\" }]",
        "",
    );
    let (child, client, _) = setup.serve(&[]).await;
    let loaded = setup.wait_listing(&["s1", "s2", "s3"], LOAD_LIMIT).await;
    let before: Vec<usize> = ["s1", "s2", "s3"]
        .iter()
        .map(|n| setup.listings(n))
        .collect();
    let found = call(&client, "search_tools", json!({"query": "lookup"})).await;
    let after: Vec<usize> = ["s1", "s2", "s3"]
        .iter()
        .map(|n| setup.listings(n))
        .collect();
    let shut = setup.processes("shut");
    stop(child, client).await;
    assert!(
        loaded,
        "no call was made, and serve had not asked every server for its listing \
         {LOAD_LIMIT:?} after initialize (listings {before:?}): {}",
        setup.stderr()
    );
    assert_eq!(before, vec![1, 1, 1], "each server listed once by the load");
    assert_found(&found, &["s1", "s2", "s3"]);
    assert_eq!(after, vec![1, 1, 1], "the first call listed again");
    assert_eq!(shut, 0, "a server [servers] excludes was started");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_a_first_call_during_the_load_waits_for_the_slowest_not_the_sum() {
    // Three servers that each hold their listing `HOLD`, `search_tools`
    // sent as soon as `initialize` is answered: it waits for the load and
    // finds all three servers' tools. The load lists them at once, which is
    // shown by order, not by a time bound (#488's rule on #485). An answer
    // leaves `HOLD` after its request at the earliest, so requests that
    // arrived less than `HOLD` apart each arrived before the other's
    // answer could leave: the waits overlap. Servers listed one after
    // another put `HOLD` or more between their requests. `HOLD` is long
    // enough that a start spread at the box's load cannot reach it.
    // (Passes on main, which lists every server at once at the first call:
    // it guards the change. The load done one server after another must
    // turn it red, a mutant run on the build by someone other than its
    // builder: 8245953285 on #485.)
    const HOLD: Duration = Duration::from_secs(5);
    let hold_ms = u64::try_from(HOLD.as_millis()).expect("ms");
    let setup = Setup::new(
        "code",
        vec![
            server("s1", Some(hold_ms)),
            server("s2", Some(hold_ms)),
            server("s3", Some(hold_ms)),
        ],
        "",
        "",
    );
    let (child, client, _) = setup.serve(&[]).await;
    let found = call(&client, "search_tools", json!({"query": "lookup"})).await;
    let arrived: Vec<Vec<u64>> = ["s1", "s2", "s3"]
        .iter()
        .map(|n| setup.listing_arrivals(n))
        .collect();
    stop(child, client).await;
    assert_found(&found, &["s1", "s2", "s3"]);
    assert!(
        arrived.iter().all(|one| one.len() == 1),
        "each server listed once: {arrived:?}"
    );
    let first = arrived.iter().map(|one| one[0]).min().expect("three");
    let last = arrived.iter().map(|one| one[0]).max().expect("three");
    assert!(
        last - first < hold_ms,
        "the listings did not overlap: the requests arrived {} ms apart ({arrived:?}), and \
         each answer is held {HOLD:?}: the servers were listed one after another",
        last - first
    );
}

/// #848: `serve` with the load's task for `held` held before it takes that
/// server's guard (`load_guard.<held>`), and the load held once it has
/// ended (`load_ended`). `search_tools` is sent while the load's task is
/// held, so the call's own task takes `held`'s guard and lists it, and the
/// call is answered. Then the load's task is let go. Returns once the load
/// has ended: the child, the client, the call's answer, `held`'s listings
/// when the call was answered, and the hold's directory.
async fn first_call_lists_before_the_load(
    setup: &Setup,
    held: &str,
) -> (Child, Client, Value, usize, std::path::PathBuf) {
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's directory");
    let hook = format!("hold:load_guard.{held},load_ended:{}", hold.display());
    let (child, client, _) = setup.serve(&[("CALLGATE_TEST_STORE", &hook)]).await;
    let waited = hold.join(format!("load_guard.{held}-held"));
    assert!(
        wait_for_file(&waited, LOAD_LIMIT).await,
        "the load's task for {held} was not held before its guard: {}",
        setup.stderr()
    );
    assert_eq!(
        setup.listings(held),
        0,
        "{held} was listed while the load's task for it was held"
    );
    let found = call(&client, "search_tools", json!({"query": "lookup"})).await;
    let by_the_call = setup.listings(held);
    std::fs::write(hold.join(format!("load_guard.{held}-release")), "").expect("release");
    assert!(
        wait_for_file(&hold.join("load_ended-held"), LOAD_LIMIT).await,
        "the load did not end: {}",
        setup.stderr()
    );
    (child, client, found, by_the_call, hold)
}

/// Waits at most `within` for `path` to exist; whether it does.
async fn wait_for_file(path: &Path, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while !path.exists() {
        if Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_848_the_load_lists_no_server_a_first_call_listed_before_its_turn() {
    // #848, row a (ruling 8285983577): the first call's task takes `s2`'s
    // guard before the load's task for `s2` does, which the hook
    // `load_guard.s2` forces: the call lists `s2` itself and is answered.
    // The load's task then finds the call's listing of `s2`, kept after the
    // load's look at `s2`'s epoch now, and takes it: it lists nothing. The
    // listings say `ttlMs` 0, so the call's listing is not fresh; on `main`
    // the load listed `s2` a second time (the hosted failure of
    // `con_001_a_first_call_during_the_load_waits_for_the_slowest_not_the_sum`
    // in run 53160523382).
    let ttl0 = json!({"list_result": {"ttlMs": 0}});
    let setup = Setup::new(
        "code",
        vec![
            server_with("s1", ttl0.clone()),
            server_with("s2", ttl0.clone()),
            server_with("s3", ttl0),
        ],
        "",
        "",
    );
    let (child, client, found, by_the_call, hold) =
        first_call_lists_before_the_load(&setup, "s2").await;
    let listed: Vec<usize> = ["s1", "s2", "s3"]
        .iter()
        .map(|n| setup.listings(n))
        .collect();
    std::fs::write(hold.join("load_ended-release"), "").expect("release");
    stop(child, client).await;
    assert_found(&found, &["s1", "s2", "s3"]);
    assert_eq!(by_the_call, 1, "the call did not list s2 itself");
    assert_eq!(
        listed,
        vec![1, 1, 1],
        "each server listed once: the load listed s2 again after the first call had listed it"
    );
}

#[rstest::rstest]
#[case::out_of_date_at_once(0, 1)]
#[case::fresh(600_000, 0)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_848_after_the_load_took_a_first_calls_listing_the_next_request_keeps_its_time(
    #[case] ttl_ms: u64,
    #[case] listed_again: usize,
) {
    // #848, row b (rule 2 of 8285983577): the load takes the first call's
    // listing of `s2` and gives it no use, so the next request has the
    // ordinary rules: with `ttlMs` 0 it lists `s2` once more, and with a
    // fresh listing it lists nothing. No request is served a listing out
    // of its time.
    let ttl = json!({"list_result": {"ttlMs": ttl_ms}});
    let setup = Setup::new(
        "code",
        vec![
            server_with("s1", ttl.clone()),
            server_with("s2", ttl.clone()),
            server_with("s3", ttl),
        ],
        "",
        "",
    );
    let (child, client, found, _, hold) = first_call_lists_before_the_load(&setup, "s2").await;
    let before = setup.listings("s2");
    let next = call(&client, "search_tools", json!({"query": "lookup"})).await;
    let after = setup.listings("s2");
    std::fs::write(hold.join("load_ended-release"), "").expect("release");
    stop(child, client).await;
    assert_found(&found, &["s1", "s2", "s3"]);
    assert_found(&next, &["s1", "s2", "s3"]);
    assert_eq!(
        after - before,
        listed_again,
        "with `ttlMs` {ttl_ms}, the next request listed s2 {} times (listings {before} before it, \
         {after} after)",
        after - before
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_848_the_load_lists_a_server_whose_epoch_moved_after_a_first_calls_listing() {
    // #848, row c (rule 1 of 8285983577): the same order, but `s2` sends
    // `notifications/tools/list_changed` before each listing result, so its
    // epoch moves after the first call's listing was taken and before the
    // load's turn. That listing is out of date, fresh `ttlMs` or not: the
    // load lists `s2` itself.
    let fresh = json!({"list_result": {"ttlMs": 600_000}});
    let setup = Setup::new(
        "code",
        vec![
            server_with("s1", fresh.clone()),
            server_with(
                "s2",
                json!({"list_result": {"ttlMs": 600_000}, "list_changed_with_each_listing": true}),
            ),
            server_with("s3", fresh),
        ],
        "",
        "",
    );
    let (child, client, found, by_the_call, hold) =
        first_call_lists_before_the_load(&setup, "s2").await;
    let listed = setup.listings("s2");
    std::fs::write(hold.join("load_ended-release"), "").expect("release");
    stop(child, client).await;
    assert_found(&found, &["s1", "s2", "s3"]);
    assert_eq!(by_the_call, 1, "the call did not list s2 itself");
    assert_eq!(
        listed, 2,
        "s2 listed {listed} times: after its epoch moved, the load did not list it once more"
    );
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_no_call_is_decided_on_a_partial_catalog(
    #[values("code", "passthrough")] mode: &str,
) {
    // `fast1` and `fast2` list at once, `slow` after 5 s. Once the load has
    // asked all three, a call to `slow.lookup` is sent while `slow` is still
    // listing: it waits for that listing, is allowed and sent, and is not
    // refused as an unknown tool. The call goes out about 200 ms after the
    // load asked `slow`; checking it went out under 4 s leaves 1 s or more
    // on both sides at the box's load (#488's rule on #485).
    let setup = Setup::new(
        mode,
        vec![
            server("fast1", None),
            server("fast2", None),
            server("slow", Some(5000)),
        ],
        "",
        "",
    );
    let (child, client, _) = setup.serve(&[]).await;
    let loading = setup
        .wait_listing(&["fast1", "fast2", "slow"], Duration::from_secs(20))
        .await;
    if !loading {
        stop(child, client).await;
        panic!(
            "serve did not begin listing its servers at start: {}",
            setup.stderr()
        );
    }
    let load_seen = Instant::now();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let sent_after = load_seen.elapsed();
    let answer = if mode == "passthrough" {
        call(&client, "slow__lookup", json!({})).await
    } else {
        call(
            &client,
            "call_tool",
            json!({"tool": "slow.lookup", "arguments": {}}),
        )
        .await
    };
    let calls = setup.calls("slow");
    let listings = setup.listings("slow");
    stop(child, client).await;
    assert!(
        sent_after < Duration::from_secs(4),
        "the call was sent {sent_after:?} after slow's listing began, not during it"
    );
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert!(answer.to_string().contains("slow found"), "{answer}");
    assert_eq!(calls, 1, "slow.lookup was not sent once");
    assert_eq!(listings, 1, "slow was listed again for the call");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_load_first_use_starts_nothing_before_a_call() {
    // `[servers] load = "first_use"`, today's behaviour: no server process
    // exists until a call needs one, and a call to `s1` starts `s1` only.
    let setup = Setup::new(
        "code",
        vec![server("s1", None), server("s2", None), server("s3", None)],
        "load = \"first_use\"",
        "",
    );
    let (child, client, _) = setup.serve(&[]).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let before: Vec<usize> = ["s1", "s2", "s3"]
        .iter()
        .map(|n| setup.processes(n))
        .collect();
    let answer = call(
        &client,
        "call_tool",
        json!({"tool": "s1.lookup", "arguments": {}}),
    )
    .await;
    let after: Vec<usize> = ["s1", "s2", "s3"]
        .iter()
        .map(|n| setup.processes(n))
        .collect();
    stop(child, client).await;
    assert_eq!(before, vec![0, 0, 0], "a server started before any call");
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(after, vec![1, 0, 0], "a call to s1 started another server");
}

/// The lines of `stderr` about server `name` failing: they name it and say
/// it failed. (`serve`'s start line names every server, and says nothing
/// of failing.)
fn failure_lines<'a>(stderr: &'a str, name: &str) -> Vec<&'a str> {
    stderr
        .lines()
        .filter(|line| {
            let lower = line.to_lowercase();
            line.contains(name)
                && ["fail", "error", "cannot", "unavailable", "exit", "closed"]
                    .iter()
                    .any(|word| lower.contains(word))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_a_server_that_fails_at_the_load_is_reported_at_its_first_call() {
    // `gone` cannot start until the file `fixed` exists; `s1` works.
    // - At `debug`, the load's failure of `gone` is logged before any call,
    //   at `debug` and no higher.
    // - The first call to `gone` is refused with `server_unavailable`,
    //   naming it, as today; once `gone` can start, a later call reaches it
    //   (it is tried again).
    // - At the default level, a `serve` whose client calls nothing logs
    //   nothing about it.
    let specs = || {
        vec![
            server("s1", None),
            Spec {
                name: "gone",
                list_delay_ms: None,
                start: Start::NeedsFile("fixed"),
                more: Value::Null,
            },
        ]
    };

    let setup = Setup::new("code", specs(), "", "");
    let (child, client, _) = setup.serve(&[("CALLGATE_LOG", "debug")]).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut logged = Vec::new();
    while Instant::now() < deadline {
        let stderr = setup.stderr();
        logged = failure_lines(&stderr, "gone")
            .into_iter()
            .map(str::to_owned)
            .collect();
        if !logged.is_empty() && setup.listings("s1") > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let before_call = logged;
    let refused = call(
        &client,
        "call_tool",
        json!({"tool": "gone.lookup", "arguments": {}}),
    )
    .await;
    std::fs::write(setup.path().join("fixed"), "").expect("fix gone");
    let mut reached = Value::Null;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        reached = call(
            &client,
            "call_tool",
            json!({"tool": "gone.lookup", "arguments": {}}),
        )
        .await;
        if reached["isError"] != json!(true) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let calls = setup.calls("gone");
    stop(child, client).await;
    assert!(
        !before_call.is_empty(),
        "the load's failure of gone was not logged at debug before any call: {}",
        setup.stderr()
    );
    for line in &before_call {
        assert!(
            line.contains("DEBUG"),
            "the load's failure was logged above debug: {line}"
        );
    }
    assert_eq!(refused["isError"], json!(true), "{refused}");
    assert_eq!(
        refused["structuredContent"]["code"],
        json!("server_unavailable"),
        "{refused}"
    );
    assert!(refused.to_string().contains("gone"), "{refused}");
    assert_ne!(
        reached["isError"],
        json!(true),
        "gone was not tried again once it could start: {reached}"
    );
    assert!(reached.to_string().contains("gone found"), "{reached}");
    assert_eq!(calls, 1);

    // The default level: nothing about gone, with no call.
    let setup = Setup::new("code", specs(), "", "");
    let (child, client, _) = setup.serve(&[]).await;
    let _ = setup.wait_listing(&["s1"], Duration::from_secs(20)).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    stop(child, client).await;
    let stderr = setup.stderr();
    assert_eq!(
        failure_lines(&stderr, "gone"),
        Vec::<&str>::new(),
        "a serve whose client called nothing logged gone's failure: {stderr}"
    );
}

#[rstest::rstest]
#[case::the_client_leaves("the_client_leaves")]
#[case::sigterm("sigterm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_stopping_during_the_load_leaves_no_server(#[case] how: &str) {
    // Three servers that hold each listing a minute, each behind a wrapper
    // that leaves `sleep <marker>` behind. Once the load has started all
    // three and asked them to list, `serve` is stopped (its client leaves,
    // or SIGTERM): it exits 0, and nothing of any server is left.
    let n = if how == "sigterm" { 10 } else { 20 };
    let marks: Vec<String> = (0..3).map(|i| marker(n + i)).collect();
    let specs = ["s1", "s2", "s3"]
        .into_iter()
        .zip(&marks)
        .map(|(name, mark)| Spec {
            name,
            list_delay_ms: Some(60_000),
            start: Start::LeavesSleep(mark.clone()),
            more: Value::Null,
        })
        .collect();
    let setup = Setup::new("code", specs, "", "");
    let (mut child, client, _) = setup.serve(&[]).await;
    let loading = setup
        .wait_listing(&["s1", "s2", "s3"], Duration::from_secs(20))
        .await;
    let all_running = marks.iter().all(|mark| running(&format!("sleep {mark}")));
    if !loading || !all_running {
        stop(child, client).await;
        for mark in &marks {
            let _ = left_after(&format!("sleep {mark}"), Duration::ZERO);
        }
        panic!(
            "serve did not start and list its servers at start (listing: {loading}, \
             running: {all_running}): {}",
            setup.stderr()
        );
    }
    let status = if how == "sigterm" {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &child.id().expect("pid").to_string()])
            .status();
        let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
            .await
            .map(|waited| waited.expect("wait"));
        drop(client);
        status
    } else {
        drop(client);
        tokio::time::timeout(Duration::from_secs(30), child.wait())
            .await
            .map(|waited| waited.expect("wait"))
    };
    let mut left = Vec::new();
    for mark in &marks {
        left.extend(left_after(&format!("sleep {mark}"), Duration::from_secs(3)));
    }
    for (name, mock) in &setup.mocks {
        let pattern = mock.scenario_path().display().to_string();
        let pids = left_after(&pattern, Duration::from_secs(3));
        left.extend(pids.into_iter().map(|pid| format!("{name}: {pid}")));
    }
    assert!(
        status.as_ref().is_ok_and(std::process::ExitStatus::success),
        "serve did not stop cleanly during the load ({how}): {status:?}"
    );
    assert!(
        left.is_empty(),
        "left after serve stopped during the load: {left:?}"
    );
}

/// The lines of `stderr` that say server `name`'s process was reaped.
fn reaped_lines<'a>(stderr: &'a str, name: &str) -> Vec<&'a str> {
    stderr
        .lines()
        .filter(|line| {
            line.contains("the server's process was reaped")
                && (line.contains(&format!("server=\"{name}\""))
                    || line.contains(&format!("server={name} ")))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_a_server_started_at_the_load_that_crashes_later_is_reaped_at_info() {
    // Mutant 8 of 8254726628 on #786 (`started()` never called): the load
    // starts its servers quietly, and the quiet ends once a server has
    // started. `s1` starts at the load and is killed afterwards: its
    // process's end is a crash, reaped (here by `serve`'s stop) at `info`,
    // as for a server a call started. `gone` fails to start at the load:
    // its end is reaped at
    // `debug` and no higher, and reported at its first call (the row
    // above).
    let setup = Setup::new(
        "code",
        vec![
            server("s1", None),
            Spec {
                name: "gone",
                list_delay_ms: None,
                start: Start::NeedsFile("fixed"),
                more: Value::Null,
            },
        ],
        "",
        "",
    );
    let (child, client, _) = setup.serve(&[("CALLGATE_LOG", "debug")]).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline
        && (setup.listings("s1") == 0 || reaped_lines(&setup.stderr(), "gone").is_empty())
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let pids = setup.mock("s1").pids();
    assert_eq!(
        pids.len(),
        1,
        "the load started s1 other than once: {pids:?}"
    );
    // The kit's kill returns once the process has exited. `serve`'s stop
    // then reaps it: a server that ended by itself, killed, is reaped as a
    // crash; one that `serve` stopped would have exited 0 when its input
    // closed, which is reaped at `debug`.
    setup.mock("s1").kill(pids[0]);
    stop(child, client).await;
    let stderr = setup.stderr();
    let s1 = reaped_lines(&stderr, "s1");
    let gone = reaped_lines(&stderr, "gone");
    assert!(
        !gone.is_empty(),
        "gone's failed start at the load was not reaped: {stderr}"
    );
    for line in &gone {
        assert!(
            line.contains("DEBUG"),
            "gone's failed start at the load was reaped above debug: {line}"
        );
    }
    assert_eq!(s1.len(), 1, "s1's crash was not reaped once: {stderr}");
    assert!(
        s1[0].contains(" INFO "),
        "s1, started at the load and killed afterwards, was reaped at another level than \
         info: {}",
        s1[0]
    );
}

#[rstest::rstest]
#[case::the_client_leaves("the_client_leaves")]
#[case::sigterm("sigterm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_a_stop_during_a_hung_start_at_the_load_does_not_wait_it_out(#[case] how: &str) {
    // Mutant 9 of 8254726628 on #786 (the stop without `load.abort()`):
    // `hang` never answers its handshake, and its `timeout` is 2 minutes,
    // so the load's start of it holds the server for that long. `serve` is
    // stopped once the load has started it (its client leaves, or
    // SIGTERM): the stop ends the load first, so it does not wait out the
    // start. `serve` exits 0 within 30 s, a quarter of the `timeout`, and
    // nothing of `hang` is left.
    let mark = marker(50 + u32::from(how == "sigterm"));
    let hang = format!(
        "[server.hang]\ncommand = \"/bin/sh\"\nargs = [\"-c\", \"exec sleep {mark}\"]\n\
         timeout = \"2m\"\n"
    );
    let setup = Setup::new("code", Vec::new(), "", &hang);
    let (mut child, client, _) = setup.serve(&[]).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline && !running(&format!("sleep {mark}")) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !running(&format!("sleep {mark}")) {
        stop(child, client).await;
        panic!("the load did not start hang: {}", setup.stderr());
    }
    let asked = Instant::now();
    if how == "sigterm" {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &child.id().expect("pid").to_string()])
            .status();
    } else {
        drop(client);
    }
    let status = tokio::time::timeout(Duration::from_secs(150), child.wait())
        .await
        .map(|waited| waited.expect("wait"));
    let took = asked.elapsed();
    let left = left_after(&format!("sleep {mark}"), Duration::from_secs(3));
    assert!(
        status.as_ref().is_ok_and(std::process::ExitStatus::success),
        "serve did not stop cleanly during a hung start at the load ({how}): {status:?}"
    );
    assert!(
        took < Duration::from_secs(30),
        "serve took {took:?} to stop during a hung start at the load ({how}): it waited \
         out the start"
    );
    assert!(left.is_empty(), "left after serve stopped: {left:?}");
}

#[rstest::rstest]
#[case::a_lookup("lookup_looked")]
#[case::the_catalog("catalog_looked")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_a_listing_the_load_keeps_while_a_request_looks_is_taken(#[case] stage: &str) {
    // The hosted run at 12e3e3c3 on #786: a request that looked for `s1`'s
    // listing, found none and then waited, listed `s1` again when the
    // load kept its listing between the request's look and its wait. The
    // request counts as kept while it waited every listing kept after its
    // look began, so it takes the load's: `s1` is listed once.
    //
    // `s1` holds its listing `HOLD_MS`. The request is held after its look
    // (`CALLGATE_TEST_STORE=hold:<stage>:<dir>`) until 3 s after the load's
    // listing could first be answered, so the load keeps it meanwhile.
    // `lookup_looked`: a direct call in passthrough, which looks `s1.lookup`
    // up; `catalog_looked`: `search_tools`, which reads the catalog.
    const HOLD_MS: u64 = 5_000;
    let mode = if stage == "lookup_looked" {
        "passthrough"
    } else {
        "code"
    };
    let setup = Setup::new(mode, vec![server("s1", Some(HOLD_MS))], "", "");
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's directory");
    let hook = format!("hold:{stage}:{}", hold.display());
    let (child, client, _) = setup.serve(&[("CALLGATE_TEST_STORE", &hook)]).await;
    assert!(
        setup.wait_listing(&["s1"], LOAD_LIMIT).await,
        "the load did not list s1: {}",
        setup.stderr()
    );
    let arrived = setup.listing_arrivals("s1")[0];
    let lookup = stage == "lookup_looked";
    let request = tokio::spawn(async move {
        let answer = if lookup {
            call(&client, "s1__lookup", json!({})).await
        } else {
            call(&client, "search_tools", json!({"query": "lookup"})).await
        };
        (client, answer)
    });
    let held = hold.join(format!("{stage}-held"));
    let deadline = Instant::now() + Duration::from_secs(20);
    while !held.exists() && !request.is_finished() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        held.exists(),
        "the request was not held after its look ({stage}): {}",
        setup.stderr()
    );
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_millis();
        if u64::try_from(now).expect("ms") >= arrived + HOLD_MS + 3_000 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    std::fs::write(hold.join(format!("{stage}-release")), "").expect("release");
    let (client, answer) = request.await.expect("the request");
    let listed = setup.listings("s1");
    stop(child, client).await;
    assert_ne!(answer["isError"], json!(true), "{stage}: {answer}");
    assert!(answer.to_string().contains("s1"), "{stage}: {answer}");
    assert_eq!(
        listed, 1,
        "{stage}: the request listed s1 again: it missed the listing the load kept while it \
         looked"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_initialize_and_tools_list_do_not_wait_for_the_load() {
    // Item 1: `initialize` and `tools/list` are answered without waiting
    // for the load. Three servers that hold each listing 10 s: `initialize`
    // and code mode's `tools/list` are both answered in under 5 s, well
    // before any listing could have ended, with room on both sides at the
    // box's load (#488's rule on #485). (Passes on main, where nothing is
    // loaded at start: it guards the change.)
    let setup = Setup::new(
        "code",
        vec![
            server("s1", Some(10_000)),
            server("s2", Some(10_000)),
            server("s3", Some(10_000)),
        ],
        "",
        "",
    );
    let (child, client, spawned) = setup.serve(&[]).await;
    let tools = tokio::time::timeout(LIMIT, client.list_all_tools())
        .await
        .expect("tools/list in time")
        .expect("tools/list");
    let took = spawned.elapsed();
    stop(child, client).await;
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
    assert!(names.contains(&"search_tools".to_owned()), "{names:?}");
    assert!(
        took < Duration::from_secs(5),
        "initialize and tools/list took {took:?}: they waited for the load"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_passthrough_tools_list_during_the_load_answers_with_every_server() {
    // Point 2 of 8250185462 on #786: in passthrough, `tools/list` needs
    // every server, so one sent during the load waits for what is still
    // loading and answers with all three servers' tools. Three servers that
    // hold each listing `HOLD`; `tools/list` is sent once all three have
    // received the load's request, and before any of them can have
    // answered it: shown by order, the send against the first arrival plus
    // `HOLD` (#488's rule on #485). Each server is listed once: the request
    // takes the load's listings, which it waited for.
    const HOLD: Duration = Duration::from_secs(5);
    let hold_ms = u64::try_from(HOLD.as_millis()).expect("ms");
    let setup = Setup::new(
        "passthrough",
        vec![
            server("s1", Some(hold_ms)),
            server("s2", Some(hold_ms)),
            server("s3", Some(hold_ms)),
        ],
        "",
        "",
    );
    let (child, client, _) = setup.serve(&[]).await;
    assert!(
        setup.wait_listing(&["s1", "s2", "s3"], LOAD_LIMIT).await,
        "the load did not list every server: {}",
        setup.stderr()
    );
    let sent = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_millis();
    let sent = u64::try_from(sent).expect("ms");
    let tools = tokio::time::timeout(LIMIT, client.list_all_tools())
        .await
        .expect("tools/list in time")
        .expect("tools/list");
    let arrived: Vec<Vec<u64>> = ["s1", "s2", "s3"]
        .iter()
        .map(|n| setup.listing_arrivals(n))
        .collect();
    stop(child, client).await;
    let first = arrived
        .iter()
        .filter_map(|one| one.first().copied())
        .min()
        .expect("three");
    assert!(
        sent < first + hold_ms,
        "tools/list was sent {} ms after the first listing arrived, past `HOLD`: \
         not during the load",
        sent.saturating_sub(first)
    );
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
    for name in ["s1__lookup", "s2__lookup", "s3__lookup"] {
        assert!(
            names.contains(&name.to_owned()),
            "{name} is not in the answer: {names:?}"
        );
    }
    assert!(
        arrived.iter().all(|one| one.len() == 1),
        "each server listed once, by the load: {arrived:?}"
    );
}

#[test]
fn con_001_check_takes_servers_load_start_or_first_use() {
    // Item 5: `[servers] load` is `"start"` (the default) or `"first_use"`;
    // anything else is refused at its line, naming the key.
    let check = |value: &str| {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(
            dir.path().join("callgate.toml"),
            format!("version = 1\n\n[servers]\nload = {value}\n"),
        )
        .expect("write");
        let result = callgate(dir.path(), &["check"]);
        (dir, result)
    };
    for value in ["\"start\"", "\"first_use\""] {
        let (_dir, result) = check(value);
        assert_valid(&result, "callgate.toml");
    }
    for value in [
        "\"lazy\"",
        "\"first-use\"",
        "\"Start\"",
        "\"\"",
        "1",
        "true",
    ] {
        let (_dir, result) = check(value);
        assert_invalid(&result, "callgate.toml", Some(4));
        assert_mentions(&result.stderr, &["load"]);
    }
}

/// `serve --stdio` with `env`, spawned with no handshake: a start held
/// before it answers anything. Its stderr goes to `serve.stderr`.
fn spawn_serve(setup: &Setup, env: &[(&str, &str)]) -> Child {
    let dir = setup.path();
    Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"))
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(dir.join("serve.stderr")).expect("stderr file"))
        .kill_on_drop(true)
        .spawn()
        .expect("start callgate serve")
}

#[rstest::rstest]
#[case::the_sweeps_limit("the_sweeps_limit", false)]
#[case::the_sweeps_limit_with_term_ignored("the_sweeps_limit", true)]
#[case::sigterm("sigterm", false)]
#[case::sigterm_with_term_ignored("sigterm", true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_a_start_that_ends_at_the_sweep_leaves_no_server(
    #[case] how: &str,
    #[case] ignores_term: bool,
) {
    // Finding 2 of the reviewer's read 8250569205, ruled in 8250601740:
    // criterion 6, no orphan, for a start that ends early. `load = "start"`
    // and the start held at its last step, the sweep; it ends there by the
    // sweep's limit (exit 1) or by SIGTERM. One server, behind a wrapper
    // that leaves `sleep <marker>` behind (and, in two cases, ignores
    // SIGTERM with it), holding its listing a minute. If anything started
    // it, it is given 5 s to show; then the start ends, and 6 s after
    // `serve` has ended nothing of the server is left.
    let mark = marker(40 + u32::from(how == "sigterm") * 2 + u32::from(ignores_term));
    let start = if ignores_term {
        Start::LeavesSleepIgnoringTerm(mark.clone())
    } else {
        Start::LeavesSleep(mark.clone())
    };
    let setup = Setup::new(
        "code",
        vec![Spec {
            name: "s1",
            list_delay_ms: Some(60_000),
            start,
            more: Value::Null,
        }],
        "",
        "",
    );
    let held = setup.path().join("held");
    let held_text = held.display().to_string();
    let mut env = vec![
        ("CALLGATE_TEST_START_HOLD", "sweep"),
        ("CALLGATE_TEST_START_HELD", held_text.as_str()),
    ];
    if how == "the_sweeps_limit" {
        env.push(("CALLGATE_TEST_START_HOLD_MS", "60000"));
        env.push(("CALLGATE_TEST_START_LIMIT_MS", "8000"));
    }
    let mut child = spawn_serve(&setup, &env);
    let deadline = Instant::now() + LOAD_LIMIT;
    while !held.exists() {
        assert!(
            Instant::now() < deadline,
            "the start was not held at the sweep: {}",
            setup.stderr()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let seen = Instant::now() + Duration::from_secs(5);
    while !running(&format!("sleep {mark}")) && Instant::now() < seen {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if how == "sigterm" {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &child.id().expect("pid").to_string()])
            .status();
    }
    let status = tokio::time::timeout(Duration::from_secs(60), child.wait())
        .await
        .map(|waited| waited.expect("wait"));
    let mut left = left_after(&format!("sleep {mark}"), Duration::from_secs(6));
    for (name, mock) in &setup.mocks {
        let pattern = mock.scenario_path().display().to_string();
        let pids = left_after(&pattern, Duration::from_secs(3));
        left.extend(pids.into_iter().map(|pid| format!("{name}: {pid}")));
    }
    assert!(
        status.is_ok(),
        "serve did not end ({how}): {}",
        setup.stderr()
    );
    assert!(
        left.is_empty(),
        "left after a start ended at the sweep ({how}, ignoring SIGTERM: {ignores_term}): {left:?}"
    );
}
