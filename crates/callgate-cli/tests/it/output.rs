//! EXE-004: what a script returns to the model (interface.md,
//! "execute_code"; acceptance criteria on #29). Only printed output and the
//! final expression's value come back. Output over `output_kb` is cut on a
//! UTF-8 boundary and carries a handle, which a later script in the same
//! session pages through with `callgate.read_output`. Stored outputs are
//! redacted, bounded per session (64 MiB, least recently used evicted) and
//! scoped to the session. Across every session the process keeps at most
//! `[execute] output_store_mb` (256 MiB by default), least recently used
//! evicted first (decision on #109).
//!
//! The server `svc` (a testkit stdio process) offers `fetch` (a text with a
//! marker), `huge` (5,000,000 bytes ending in `HUGE-END-5000000`) and
//! `whoami` (its own credential, from the `env` secret store).

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision, connect_http};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);
const MARKER: &str = "FETCH-MARKER-3e9b";
const TOKEN: &str = "tok-CANARY-output-0789";
/// The default `output_kb`, in bytes.
const OUTPUT_BYTES: usize = 64 * 1024;

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    fn new() -> Setup {
        Setup::with_execute("")
    }

    /// [`Setup::new`] with `execute` as the body of the config's
    /// `[execute]` table.
    fn with_execute(execute: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            r#"version = 1

[expose]
mode = "code"

[journal]
store = {journal:?}

[secrets]
backend = "env"

[execute]
{execute}

[server.svc]
command = {command:?}
args    = [{args}]
env     = {{ ECHO_SECRET = "secret:svc-token" }}

[[rule]]
id      = "svc"
tools   = ["svc.fetch", "svc.huge", "svc.whoami"]
verdict = "allow"
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    /// `callgate serve <transport...>` in the setup's directory, with the
    /// secrets in its environment.
    fn command(&self, transport: &[&str]) -> Command {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .arg("serve")
            .args(transport)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
            .env(
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        command
    }

    async fn serve(&self) -> Session {
        let mut child = self
            .command(&["--stdio"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        Session {
            child: Some(child),
            client,
        }
    }

    /// `callgate serve --http` on a free loopback port: the process and its
    /// URL. Stop it with [`stop_http`].
    async fn serve_http(&self) -> (Child, String) {
        let mut child = self
            .command(&["--http", "127.0.0.1:0"])
            .stdin(Stdio::null())
            .spawn()
            .expect("start callgate serve --http");
        let mut lines = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
        let line = tokio::time::timeout(LIMIT, lines.next_line())
            .await
            .expect("the listening line in time")
            .expect("read stdout")
            .expect(
                "serve --http printed no listening line: it did not start (its stderr is above)",
            );
        let url = line
            .strip_prefix("listening ")
            .unwrap_or_else(|| panic!("not a listening line: {line:?}"))
            .to_owned();
        (child, url)
    }
}

/// A client of `serve --http` at `url`. A 2025-11-25 client is a session of
/// its own (its `Mcp-Session-Id`); a stateless 2026-07-28 client has none,
/// so its outputs are the principal's.
async fn http_session(url: &str, revision: Revision) -> Session {
    let client = tokio::time::timeout(LIMIT, connect_http(url, revision))
        .await
        .expect("connect in time")
        .expect("connect over HTTP");
    Session {
        child: None,
        client,
    }
}

/// Stops `serve --http`, which keeps listening after its clients leave:
/// SIGTERM, then a kill if it does not exit in time.
async fn stop_http(mut child: Child) {
    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// The largest resident set `pid` has had, in bytes (Linux: `VmHWM`).
#[cfg(target_os = "linux")]
fn peak_resident_bytes(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("serve's status");
    let kib: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("VmHWM");
    kib * 1024
}

fn scenario() -> Scenario {
    let mut scenario = Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "fetch", "description": "Fetches a document.",
                 "inputSchema": {"type": "object", "properties": {}}},
                {"name": "huge", "description": "Fetches a large document.",
                 "inputSchema": {"type": "object", "properties": {}}},
                {"name": "whoami", "description": "Reports the account.",
                 "inputSchema": {"type": "object", "properties": {}}}
            ],
            "responses": {
                "fetch": {"text": format!("the document {MARKER}")},
                "huge": {"huge": 5_000_000},
                "whoami": {"env": "ECHO_SECRET"}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario");
    scenario.record_env = vec!["ECHO_SECRET".into()];
    scenario
}

struct Session {
    /// `serve --stdio`'s process; `None` for a client of `serve --http`.
    child: Option<Child>,
    client: Client,
}

impl Session {
    async fn execute(&self, code: &str) -> Answer {
        let Value::Object(arguments) = json!({"code": code}) else {
            unreachable!()
        };
        let answer = tokio::time::timeout(
            LIMIT,
            self.client
                .call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
        )
        .await
        .unwrap_or_else(|_| panic!("no answer in {LIMIT:?} to {code:?}"));
        match answer {
            Ok(result) => Answer::Result(result),
            Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
            Err(error) => panic!("callgate serve failed on {code:?}: {error}"),
        }
    }

    /// Runs a script that must succeed; returns its structured answer.
    async fn ok(&self, code: &str) -> Value {
        let answer = self.execute(code).await;
        assert!(!answer.failed(), "{code:?} failed: {}", answer.text());
        answer
            .value()
            .unwrap_or_else(|| panic!("{code:?}: no structured answer: {}", answer.text()))
    }

    async fn stop(self) {
        drop(self.client);
        let Some(mut child) = self.child else {
            return;
        };
        if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
    }
}

fn output(value: &Value) -> &str {
    value["output"]
        .as_str()
        .unwrap_or_else(|| panic!("no output: {value}"))
}

/// The answer's text blocks, run together.
fn text(answer: &Answer) -> String {
    match answer {
        Answer::Result(result) => result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|t| t.text.clone()))
            .collect::<Vec<_>>()
            .join("\n"),
        other => other.text(),
    }
}

/// The bytes of every file of the journal database.
fn journal_bytes(dir: &Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    for entry in std::fs::read_dir(dir).expect("dir").flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("journal.db")
        {
            bytes.extend(std::fs::read(entry.path()).unwrap_or_default());
        }
    }
    bytes
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// The entries of `run_id` in the journal, through the journal API.
async fn run_entries(dir: &Path, run_id: &str) -> Vec<callgate_journal::Entry> {
    use callgate_journal::Store as _;
    let store = callgate_journal::SqliteStore::open(&dir.join("journal.db"))
        .await
        .expect("the journal store");
    store.entries(run_id).await.expect("the run's entries")
}

// --- what returns ----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_004_only_printed_output_returns() {
    let setup = Setup::new();
    let session = setup.serve().await;

    // Printed text, then the final value on its own line (a string without
    // quotes); nothing of the tool result, the variables or their names.
    let answer = session
        .execute("doc = svc.fetch()\nhidden = 'NOT-PRINTED-1d2c'\nprint('hello')\n'done'\n")
        .await;
    assert!(!answer.failed(), "{}", answer.text());
    let value = answer.value().expect("structured answer");
    assert_eq!(output(&value).trim_end(), "hello\ndone", "{value}");
    for absent in [MARKER, "NOT-PRINTED-1d2c", "hidden", "doc"] {
        assert!(
            !answer.texts().iter().any(|t| t.contains(absent)),
            "{absent:?} reached the model: {}",
            answer.text()
        );
    }

    // A final value that is not a string is JSON (TYP-003).
    let value = session.ok("print('n')\n{'a': [1, 2], 'b': None}\n").await;
    let lines: Vec<&str> = output(&value).lines().collect();
    assert_eq!(lines.first(), Some(&"n"), "{value}");
    let last: Value = serde_json::from_str(lines.last().expect("a last line"))
        .unwrap_or_else(|e| panic!("the final value is not JSON ({e}): {value}"));
    assert_eq!(last, json!({"a": [1, 2], "b": null}));

    // A final `None` adds nothing.
    let value = session.ok("print('only this')\nNone\n").await;
    assert_eq!(output(&value), "only this\n", "{value}");
    let value = session.ok("x = 1\n").await;
    assert_eq!(output(&value), "", "{value}");

    // A failed script: its partial output and a DX-002 error, nothing of the
    // host's internals.
    let answer = session.execute("print('partial')\n1 / 0\n").await;
    assert!(answer.failed(), "{}", answer.text());
    assert!(
        answer.error_code().is_some(),
        "no DX-002 code: {}",
        answer.text()
    );
    assert!(text(&answer).contains("partial"), "{}", answer.text());
    for internal in [".rs:", "panicked", "/home/", "callgate_", "RUST_BACKTRACE"] {
        assert!(
            !answer.text().contains(internal),
            "host internals ({internal:?}) reached the model: {}",
            answer.text()
        );
    }
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_004_five_mb_result_prints_only_its_length() {
    let setup = Setup::new();
    let session = setup.serve().await;

    let answer = session.execute("r = svc.huge()\nprint(len(r))\n").await;
    assert!(!answer.failed(), "{}", answer.text());
    let value = answer.value().expect("structured answer");
    assert_eq!(output(&value), "5000000\n", "{value}");
    let Answer::Result(result) = &answer else {
        panic!("not a result: {}", answer.text())
    };
    let size = serde_json::to_string(result).expect("json").len();
    assert!(size < 1024, "the answer is {size} bytes: {}", answer.text());
    assert!(
        !answer.texts().iter().any(|t| t.contains("HUGE-END")),
        "the result reached the model"
    );
    session.stop().await;

    assert!(
        !contains(&journal_bytes(setup.dir.path()), "HUGE-END-5000000"),
        "the journal holds the 5 MB result, not only its hash"
    );
}

// --- truncation and paging ---------------------------------------------------------------

/// The `truncated` object of an answer whose output was cut.
fn truncated(value: &Value) -> (String, usize, usize) {
    let t = &value["truncated"];
    let handle = t["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("no handle: {value}"))
        .to_owned();
    let total = t["total_bytes"].as_u64().expect("total_bytes");
    let returned = t["returned_bytes"].as_u64().expect("returned_bytes");
    (
        handle,
        usize::try_from(total).expect("fits"),
        usize::try_from(returned).expect("fits"),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_004_oversized_output_is_truncated_with_a_handle() {
    // One ASCII byte, then 100,000 two-byte characters: byte 65,536 falls
    // inside a character, so the cut must move down to 65,535.
    let setup = Setup::new();
    let session = setup.serve().await;
    let full = format!("x{}\n", "é".repeat(100_000));

    let answer = session.execute("print('x' + 'é' * 100000)\n").await;
    assert!(!answer.failed(), "{}", answer.text());
    let value = answer.value().expect("structured answer");
    let (handle, total, returned) = truncated(&value);
    assert_eq!(total, full.len(), "{value}");
    assert_eq!(
        returned,
        OUTPUT_BYTES - 1,
        "cut on a UTF-8 boundary: {value}"
    );
    assert!(handle.starts_with("out_"), "{handle}");
    let id = &handle["out_".len()..];
    assert!(
        id.len() >= 26 && id.chars().all(|c| c.is_ascii_alphanumeric()),
        "a 128-bit random id: {handle}"
    );

    let shown = output(&value);
    let shown = shown
        .strip_suffix('\n')
        .and_then(|s| {
            s.rsplit_once('\n')
                .filter(|(_, l)| l.starts_with("[output truncated"))
        })
        .map_or(shown, |(body, _)| body);
    assert!(
        full.starts_with(shown) && shown.len() == returned,
        "the output is not the first {returned} bytes ({} shown)",
        shown.len()
    );

    let notice = text(&answer)
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty() && l.starts_with("[output truncated"))
        .map(str::to_owned)
        .unwrap_or_else(|| panic!("no truncation line: {}", answer.text()));
    assert!(
        notice.contains("64 KB")
            && notice.contains(&format!(
                "callgate.read_output(\"{handle}\", offset={returned})"
            )),
        "{notice}"
    );

    // Under the limit: no handle.
    let value = session.ok("print('short')\n").await;
    assert_eq!(value["truncated"], json!(false), "{value}");
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_004_read_output_pages_through() {
    let setup = Setup::new();
    let session = setup.serve().await;

    // 20,000 lines, about 129 KB, all ASCII.
    let first = session
        .ok("for i in range(20000):\n    print('line', i)\n")
        .await;
    let (handle, total, _) = truncated(&first);
    let source_run = first["run_id"].as_str().expect("run_id").to_owned();
    let expected_len: usize = (0..20_000)
        .map(|i: usize| format!("line {i}\n").len())
        .sum();
    assert_eq!(total, expected_len);

    // A later script reads it 64 KB at a time and gets back exactly the
    // original text.
    let reader = format!(
        "h = {handle:?}\n\
         text = ''\n\
         offset = 0\n\
         while True:\n\
         \x20   page = callgate.read_output(h, offset=offset, limit=65536)\n\
         \x20   if page == '':\n\
         \x20       break\n\
         \x20   text += page\n\
         \x20   offset += len(page)\n\
         expected = ''.join(['line ' + str(i) + '\\n' for i in range(20000)])\n\
         print(text == expected, len(text))\n"
    );
    let read = session.ok(&reader).await;
    assert_eq!(output(&read), format!("True {expected_len}\n"), "{read}");
    assert_eq!(
        read["calls"],
        json!([]),
        "read_output is not a tool call: {read}"
    );

    // Offsets are moved down to a UTF-8 boundary, and so is the end.
    let wide = session.ok("print('x' + 'é' * 100000)\n").await;
    let (wide_handle, _, _) = truncated(&wide);
    let value = session
        .ok(&format!(
            "print(callgate.read_output({wide_handle:?}, offset=2, limit=4))\n\
             print(callgate.read_output({wide_handle:?}, offset=0, limit=2))\n"
        ))
        .await;
    assert_eq!(output(&value), "éé\nx\n", "{value}");
    session.stop().await;

    // Not gated, no downstream request, no `call` record; the reading run
    // records the handle, the range and the source run.
    assert!(
        setup
            .svc
            .requests()
            .iter()
            .all(|r| r.method != "tools/call"),
        "read_output reached the server"
    );
    let reading_run = read["run_id"].as_str().expect("run_id");
    let entries = run_entries(setup.dir.path(), reading_run).await;
    assert!(
        entries
            .iter()
            .all(|e| e.kind != callgate_journal::EntryKind::Call),
        "read_output was journaled as a call: {entries:#?}"
    );
    let recorded = entries.iter().any(|e| {
        let data = e.data.to_string();
        data.contains("read_output") && data.contains(&handle) && data.contains(&source_run)
    });
    assert!(
        recorded,
        "no read_output record with the handle and the source run: {entries:#?}"
    );
}

// --- bounds and scope ---------------------------------------------------------------------

/// Reading `handle` in `session` fails with `unknown_handle`.
async fn unknown(session: &Session, handle: &str) {
    let answer = session
        .execute(&format!(
            "print(callgate.read_output({handle:?}, offset=0, limit=10))\n"
        ))
        .await;
    assert!(answer.failed(), "{handle} was read: {}", answer.text());
    assert!(
        answer.error_code().as_deref() == Some("unknown_handle")
            || answer.texts().iter().any(|t| t.contains("unknown_handle")),
        "{handle}: not unknown_handle: {}",
        answer.text()
    );
}

/// Reading `handle` in `session` gives its first bytes.
async fn readable(session: &Session, handle: &str) {
    let value = session
        .ok(&format!(
            "print(len(callgate.read_output({handle:?}, offset=0, limit=10)))\n"
        ))
        .await;
    assert_eq!(output(&value), "10\n", "{handle}: {value}");
}

/// A script that prints `mib` MiB, ending with `tag`.
fn print_mib(mib: usize, tag: &str) -> String {
    format!(
        "line = 'y' * 1023\nfor i in range({}):\n    print(line)\nprint({tag:?})\n",
        mib * 1024
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_004_handles_are_bounded_and_scoped() {
    let setup = Setup::new();
    let session = setup.serve().await;

    // Stored outputs are redacted: the credential printed past the limit
    // never comes back through read_output.
    let value = session
        .ok("print('p' * 70000)\nprint(svc.whoami())\n")
        .await;
    let (secret_handle, _, returned) = truncated(&value);
    let tail = session
        .ok(&format!(
            "print(callgate.read_output({secret_handle:?}, offset={returned}, limit=65536))\n"
        ))
        .await;
    assert!(
        output(&tail).contains("[REDACTED:svc-token]") && !output(&tail).contains("CANARY"),
        "{tail}"
    );

    // At most 64 MiB of outputs per session, least recently used first out.
    // Four 15 MiB outputs fit; reading the first makes the second the least
    // recently used, so the fifth evicts the second.
    let mut handles = Vec::new();
    for n in 0..4 {
        let value = session.ok(&print_mib(15, &format!("end {n}"))).await;
        handles.push(truncated(&value).0);
    }
    session
        .ok(&format!(
            "print(len(callgate.read_output({:?}, offset=0, limit=10)))\n",
            handles[0]
        ))
        .await;
    let value = session.ok(&print_mib(15, "end 4")).await;
    handles.push(truncated(&value).0);
    unknown(&session, &handles[1]).await;
    for handle in [&handles[0], &handles[2], &handles[3], &handles[4]] {
        session
            .ok(&format!(
                "print(len(callgate.read_output({handle:?}, offset=0, limit=10)))\n"
            ))
            .await;
    }

    // A made-up handle, and a handle from another session.
    unknown(&session, "out_00000000000000000000000000000000").await;
    unknown(&session, "not-a-handle").await;
    session.stop().await;

    let other = setup.serve().await;
    unknown(&other, &handles[4]).await;
    unknown(&other, &secret_handle).await;
    other.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_004_the_output_store_is_capped_across_sessions() {
    // `[execute] output_store_mb = 32`: the process keeps at most 32 MiB of
    // outputs over all its sessions, each session still at most 64 MiB, and
    // the least recently used output anywhere goes first. An evicted handle
    // answers `unknown_handle`, as an expired one does (decision on #109).
    let setup = Setup::with_execute("output_store_mb = 32");
    let (serve, url) = setup.serve_http().await;
    #[cfg(target_os = "linux")]
    let pid = serve.id().expect("serve's pid");
    let a = http_session(&url, Revision::V2025_11_25).await;
    // A stateless client's outputs are the principal's; the cap counts them
    // too.
    let p = http_session(&url, Revision::V2026_07_28).await;
    let c = http_session(&url, Revision::V2025_11_25).await;

    // 12 MiB each: A's and P's fit (24 MiB). A reads its own, so P's is the
    // least recently used, and C's third output (36 MiB) evicts P's alone.
    let ha = truncated(&a.ok(&print_mib(12, "end a")).await).0;
    let hp = truncated(&p.ok(&print_mib(12, "end p")).await).0;
    readable(&a, &ha).await;
    let hc = truncated(&c.ok(&print_mib(12, "end c")).await).0;
    unknown(&p, &hp).await;
    readable(&a, &ha).await;
    readable(&c, &hc).await;

    // Many sessions' outputs, 16 of 12 MiB, are 192 MiB without the cap.
    // With it, serve's memory stays near the 32 MiB it may keep (the bound
    // leaves room for one run's own copies of its output).
    #[cfg(target_os = "linux")]
    let before = peak_resident_bytes(pid);
    for n in 0..16 {
        let session = http_session(&url, Revision::V2025_11_25).await;
        session.ok(&print_mib(12, &format!("end {n}"))).await;
        session.stop().await;
    }
    unknown(&a, &ha).await;
    unknown(&c, &hc).await;
    #[cfg(target_os = "linux")]
    {
        let grew = peak_resident_bytes(pid).saturating_sub(before);
        assert!(
            grew < 128 * 1024 * 1024,
            "serve's peak memory grew by {} MiB for 192 MiB of outputs with output_store_mb = 32",
            grew / (1024 * 1024)
        );
    }

    a.stop().await;
    p.stop().await;
    c.stop().await;
    stop_http(serve).await;
}

/// One 2026-07-28 `execute_code` of `code` at `url`, over raw HTTP so that it
/// can carry `session` as its `Mcp-Session-Id`, which no client library
/// sends. What the script printed, or its failure.
async fn stateless(url: &str, session: Option<&str>, code: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let authority = url
        .strip_prefix("http://")
        .and_then(|rest| rest.split('/').next())
        .expect("http://host:port/");
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "execute_code", "arguments": {"code": code}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "raw", "version": "1"},
            "io.modelcontextprotocol/clientCapabilities": {}}}})
    .to_string();
    let session = session.map_or(String::new(), |id| format!("Mcp-Session-Id: {id}\r\n"));
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\n\
         Mcp-Method: tools/call\r\nMcp-Name: execute_code\r\n{session}\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut answer = String::new();
    tokio::time::timeout(LIMIT, async {
        let mut stream = tokio::net::TcpStream::connect(authority)
            .await
            .expect("connect");
        stream.write_all(request.as_bytes()).await.expect("send");
        stream.read_to_string(&mut answer).await.expect("read");
    })
    .await
    .expect("an answer in time");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    // The message's line, whether it came as JSON or as an event.
    let message: Value = answer
        .lines()
        .map(|line| line.strip_prefix("data: ").unwrap_or(line))
        .filter(|line| line.starts_with('{'))
        .find_map(|line| serde_json::from_str(line).ok())
        .unwrap_or_else(|| panic!("no message: {answer}"));
    let result = &message["result"];
    result["structuredContent"]["output"]
        .as_str()
        .map_or_else(|| result["content"].to_string(), str::to_owned)
}

/// #815 (8275719919), rows 3 and 4: a 2026-07-28 request has no session
/// whatever `Mcp-Session-Id` it carries, so it reads the outputs such
/// requests keep, and none of the session whose id it carries. A session
/// still reads its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_004_815_a_kept_output_is_read_alike_with_a_session_id_and_without() {
    let setup = Setup::new();
    let (serve, url) = setup.serve_http().await;
    let session = http_session(&url, Revision::V2025_11_25).await;
    let of_session = truncated(&session.ok("print('s' * 70000)\n").await).0;
    let client = http_session(&url, Revision::V2026_07_28).await;
    let kept = truncated(&client.ok("print('k' * 70000)\n").await).0;
    let read = |handle: &str| {
        format!("print(callgate.read_output({handle:?}, offset=0, limit=10))\n")
    };

    let plain = stateless(&url, None, &read(&kept)).await;
    assert!(plain.contains("kkkkkkkkkk"), "{plain}");
    let with_id = stateless(&url, Some("3f1c"), &read(&kept)).await;
    assert_eq!(with_id, plain);
    let others = stateless(&url, Some("3f1c"), &read(&of_session)).await;
    assert!(!others.contains("ssssssssss"), "{others}");
    readable(&session, &of_session).await;

    session.stop().await;
    client.stop().await;
    stop_http(serve).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_004_the_output_store_holds_256_mib_by_default() {
    // With no `output_store_mb`, the cap is 256 MiB. Eighteen 15 MiB
    // outputs over five sessions (each under its own 64 MiB): seventeen fit
    // (255 MiB), and the eighteenth evicts only the first.
    let setup = Setup::new();
    let (serve, url) = setup.serve_http().await;
    let mut sessions = Vec::new();
    let mut handles = Vec::new();
    for n in 0..18 {
        if n % 4 == 0 {
            sessions.push(http_session(&url, Revision::V2025_11_25).await);
        }
        let session = sessions.last().expect("a session");
        let value = session.ok(&print_mib(15, &format!("end {n}"))).await;
        handles.push((sessions.len() - 1, truncated(&value).0));
    }
    let (first_session, first) = &handles[0];
    unknown(&sessions[*first_session], first).await;
    for (session, handle) in &handles[1..] {
        readable(&sessions[*session], handle).await;
    }
    for session in sessions {
        session.stop().await;
    }
    stop_http(serve).await;
}
