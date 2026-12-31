//! CON-006 (#226): server allow and deny lists. A `[servers]` table in the
//! main file holds `allow` and `deny`, each a list of entries of one kind:
//! `{name = "<glob>"}`, `{command = "<absolute path>"}` or `{url = "<url>"}`.
//! A server no allow entry covers, or any deny entry covers, is never
//! started, and calls to its tools are refused before anything is sent with
//! `server_unavailable`, `details.cause: "not_allowed"` (rulings on #226).
//! - Names match by glob.
//! - Commands match by resolved path: the server's command is found on the
//!   `PATH` the server gets, both sides are canonicalized, and `serve`
//!   starts the path it matched. Arguments are not matched.
//! - URLs match by origin (scheme, host, port), with an optional path
//!   prefix on segment boundaries; a redirect must pass both lists too.

use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};

use crate::support::{Run, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(30);

/// A server, by name, and how the config reaches it.
enum Server<'a> {
    /// `command` with the mock's arguments.
    Stdio(&'a str, &'a StdioMock, String),
    /// `url`, and the mock behind it, whose tools the lock pins (CON-004)
    /// for a test that lists or calls them.
    Http(&'a str, String, Option<&'a StdioMock>),
}

/// A project serving `servers` in `mode` with `lists` (the `[servers]`
/// table's body, empty for none), every call allowed. `path` is prepended
/// to the `PATH` `serve` and its servers get.
struct Project {
    dir: tempfile::TempDir,
    path: Option<String>,
}

impl Project {
    fn new(mode: &str, servers: &[Server<'_>], lists: &str) -> Project {
        let dir = tempfile::tempdir().expect("dir");
        let journal = format!("sqlite:{}", dir.path().join("journal.db").display());
        let mut config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n"
        );
        if !lists.is_empty() {
            config.push_str(&format!("[servers]\n{lists}\n\n"));
        }
        let mut mocks: Vec<(&str, &dyn callgate_testkit::home::Listing)> = Vec::new();
        for server in servers {
            match server {
                Server::Stdio(name, mock, command) => {
                    config.push_str(&format!(
                        "[server.{name}]\ncommand = {command:?}\nargs = {:?}\n\n",
                        mock.args()
                    ));
                    mocks.push((name, *mock));
                }
                Server::Http(name, url, mock) => {
                    config.push_str(&format!("[server.{name}]\nurl = {url:?}\n\n"));
                    if let Some(mock) = mock {
                        mocks.push((name, *mock));
                    }
                }
            }
        }
        config.push_str("[[rule]]\nid      = \"all\"\nverdict = \"allow\"\n");
        callgate_testkit::home::write_config_with(
            &dir.path().join("callgate.toml"),
            &config,
            &mocks,
        );
        Project { dir, path: None }
    }

    fn path_value(&self) -> String {
        let system = std::env::var("PATH").unwrap_or_default();
        match &self.path {
            Some(first) => format!("{first}:{system}"),
            None => system,
        }
    }

    async fn serve(&self) -> (Child, Client) {
        let dir = self.dir.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", self.path_value())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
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
        (child, client)
    }

    fn callgate(&self, args: &[&str]) -> Run {
        let path = self.path_value();
        callgate_with_env(self.dir.path(), self.dir.path(), &[("PATH", &path)], args)
    }

    /// The one call of the newest run, from `runs show --json`.
    fn newest_call(&self) -> Value {
        let list = self.callgate(&["runs", "list", "--json"]);
        assert_eq!(list.code, Some(0), "runs list: {}", list.stderr);
        let runs: Value = serde_json::from_str(&list.stdout).expect("runs list --json");
        let id = runs["runs"][0]["id"].as_str().expect("a run").to_owned();
        let show = self.callgate(&["runs", "show", &id, "--json"]);
        assert_eq!(show.code, Some(0), "runs show: {}", show.stderr);
        let shown: Value = serde_json::from_str(&show.stdout).expect("runs show --json");
        shown["calls"][0].clone()
    }
}

fn mock(name: &str) -> StdioMock {
    StdioMock::new(
        &Scenario::from_json(
            &json!({"name": name, "tools": [{"name": "ping", "description": "Answers pong.",
                     "inputSchema": {"type": "object"}}]})
            .to_string(),
        )
        .expect("scenario"),
    )
}

fn program(mock: &StdioMock) -> String {
    mock.program().display().to_string()
}

/// The canonical path of the test kit's mock server program.
fn canonical_program(mock: &StdioMock) -> String {
    mock.program()
        .canonicalize()
        .expect("canonical")
        .display()
        .to_string()
}

/// A test-kit server over HTTP, as a process; returns it and its URL.
async fn http_server(mock: &StdioMock) -> (Child, String) {
    let mut child = mock
        .command()
        .args(["--http", "127.0.0.1:0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start the HTTP mock");
    let mut lines = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
    let first = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("the URL line")
        .expect("read")
        .expect("a line");
    let url = first
        .strip_prefix("listening ")
        .expect("listening <url>")
        .to_owned();
    (child, url)
}

/// The origin of `url` (`http://host:port`).
fn origin(url: &str) -> String {
    let rest = url.strip_prefix("http://").expect("http");
    let host = rest.split('/').next().expect("host");
    format!("http://{host}")
}

async fn names(client: &Client) -> Vec<String> {
    tokio::time::timeout(LIMIT, client.list_all_tools())
        .await
        .expect("tools/list in time")
        .expect("tools/list")
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect()
}

async fn call(client: &Client, tool: &str, arguments: Value) -> CallToolResult {
    let Value::Object(map) = arguments else {
        panic!("arguments must be an object")
    };
    tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(map)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result, not a protocol error")
}

/// Asserts a call to an excluded server's tool was refused with
/// `server_unavailable` and `details.cause: "not_allowed"`.
#[track_caller]
fn assert_not_allowed(result: &CallToolResult) {
    assert_eq!(result.is_error, Some(true), "{result:?}");
    let structured = result.structured_content.clone().unwrap_or_default();
    assert_eq!(
        structured["code"],
        json!("server_unavailable"),
        "{structured:#}"
    );
    assert_eq!(
        structured["details"]["cause"],
        json!("not_allowed"),
        "{structured:#}"
    );
}

/// Whether the mock ever started a process or received a request.
fn untouched(mock: &StdioMock) -> bool {
    mock.requests().is_empty()
}

// --- criteria 1, 2 and 4: excluded servers are never started --------------------------------

/// A server no allow entry covers is never started: its process never
/// runs, its tools are not offered, a call to one is refused before
/// anything is sent and journaled as rejected, and `doctor` says why.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_a_server_no_allow_entry_covers_is_never_started() {
    let (a, b) = (mock("a"), mock("b"));
    let project = Project::new(
        "passthrough",
        &[
            Server::Stdio("a", &a, program(&a)),
            Server::Stdio("b", &b, program(&b)),
        ],
        "allow = [{ name = \"a\" }]",
    );
    let (_serve, client) = project.serve().await;
    let listed = names(&client).await;
    assert!(listed.contains(&"a__ping".to_owned()), "{listed:?}");
    assert!(!listed.iter().any(|n| n.starts_with("b__")), "{listed:?}");

    let result = call(&client, "b__ping", json!({})).await;
    assert_not_allowed(&result);
    assert!(
        untouched(&b),
        "the excluded server was started: {:?}",
        b.requests()
    );
    let recorded = project.newest_call();
    assert_eq!(recorded["decision"], Value::Null, "{recorded:#}");
    assert_eq!(
        recorded["result"]["status"],
        json!("rejected"),
        "{recorded:#}"
    );

    let doctor = project.callgate(&["doctor", "--json", "--timeout", "2s"]);
    let report: Value = serde_json::from_str(&doctor.stdout).expect("doctor --json");
    let servers = report["checks"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["name"] == "servers"))
        .cloned()
        .unwrap_or_default()
        .to_string();
    assert!(
        servers.contains("\"b\"") || servers.contains("`b`") || servers.contains(" b"),
        "doctor's servers check does not name b: {servers}"
    );
    assert!(
        servers.contains("allow"),
        "doctor does not say why: {servers}"
    );
}

/// A deny entry wins over an allow entry that also matches.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_deny_wins_over_allow() {
    let (a, b) = (mock("a"), mock("b"));
    let project = Project::new(
        "passthrough",
        &[
            Server::Stdio("a", &a, program(&a)),
            Server::Stdio("b", &b, program(&b)),
        ],
        "allow = [{ name = \"*\" }]\ndeny  = [{ name = \"b\" }]",
    );
    let (_serve, client) = project.serve().await;
    let listed = names(&client).await;
    assert!(listed.contains(&"a__ping".to_owned()), "{listed:?}");
    assert!(!listed.iter().any(|n| n.starts_with("b__")), "{listed:?}");
    assert_not_allowed(&call(&client, "b__ping", json!({})).await);
    assert!(untouched(&b));
}

/// In code mode, `call_tool` is refused the same way; in a script the
/// excluded server has no module, so its name raises `NameError` and
/// leaves no call record (ruling 5).
#[tokio::test(flavor = "multi_thread")]
async fn con_006_code_mode_refuses_an_excluded_server() {
    let (a, b) = (mock("a"), mock("b"));
    let project = Project::new(
        "code",
        &[
            Server::Stdio("a", &a, program(&a)),
            Server::Stdio("b", &b, program(&b)),
        ],
        "deny = [{ name = \"b\" }]",
    );
    let (_serve, client) = project.serve().await;
    assert_not_allowed(
        &call(
            &client,
            "call_tool",
            json!({"tool": "b.ping", "arguments": {}}),
        )
        .await,
    );
    let script =
        "try:\n    b.ping()\nexcept NameError:\n    print(\"no module b\")\nprint(a.ping())\n";
    let run = call(&client, "execute_code", json!({"code": script})).await;
    let output = serde_json::to_string(&run.content).expect("json");
    assert!(output.contains("no module b"), "{output}");
    let calls = run.structured_content.clone().unwrap_or_default()["calls"].clone();
    assert_eq!(
        calls.as_array().map(Vec::len),
        Some(1),
        "only a.ping is a call: {calls:#}"
    );
    assert!(untouched(&b));
}

// --- criterion 3: matching by name, command and URL ------------------------------------------

/// Names match by glob.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_names_match_by_glob() {
    let (alpha, beta) = (mock("alpha"), mock("beta"));
    let project = Project::new(
        "passthrough",
        &[
            Server::Stdio("alpha", &alpha, program(&alpha)),
            Server::Stdio("beta", &beta, program(&beta)),
        ],
        "allow = [{ name = \"al*\" }]",
    );
    let (_serve, client) = project.serve().await;
    let listed = names(&client).await;
    assert!(listed.contains(&"alpha__ping".to_owned()), "{listed:?}");
    assert!(
        !listed.iter().any(|n| n.starts_with("beta__")),
        "{listed:?}"
    );
    assert!(untouched(&beta));
}

/// A deny entry for a command matches the program however the config
/// names it: through a symlink, through `PATH`, or with `..` segments. The
/// match is on the canonical path, never on the arguments.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn con_006_a_command_entry_cannot_be_dodged() {
    let links = tempfile::tempdir().expect("links");
    let link = links.path().join("m");
    std::os::unix::fs::symlink(mock("x").program(), &link).expect("symlink");
    let dotted = format!(
        "{}/../{}/m",
        links.path().display(),
        links.path().file_name().expect("a name").to_string_lossy()
    );
    let (by_link, by_path, by_dots, plain) = (mock("l"), mock("p"), mock("d"), mock("ok"));
    let deny = format!("deny = [{{ command = {:?} }}]", canonical_program(&plain));
    let mut project = Project::new(
        "passthrough",
        &[
            Server::Stdio("l", &by_link, link.display().to_string()),
            Server::Stdio("p", &by_path, "m".to_owned()),
            Server::Stdio("d", &by_dots, dotted),
        ],
        &deny,
    );
    project.path = Some(links.path().display().to_string());
    let (_serve, client) = project.serve().await;
    let listed = names(&client).await;
    for server in ["l", "p", "d"] {
        assert!(
            !listed.iter().any(|n| n.starts_with(&format!("{server}__"))),
            "{server} dodged the deny entry: {listed:?}"
        );
        assert_not_allowed(&call(&client, &format!("{server}__ping"), json!({})).await);
    }
    for mock in [&by_link, &by_path, &by_dots] {
        assert!(untouched(mock));
    }
}

/// #245 review, R2: a server started as the program `[servers]` matched
/// keeps, as its `argv[0]`, the path its command resolved to, as a venv's
/// interpreter needs (Python finds its venv through `argv[0]`). The file
/// that runs is still the matched one. Here any command entry starts every
/// stdio server as matched, even an unrelated deny.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_a_server_started_as_matched_keeps_its_argv0() {
    let venv = tempfile::tempdir().expect("venv");
    std::fs::create_dir_all(venv.path().join("bin")).expect("bin");
    let server = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "py", "tools": [{"name": "argv0", "description": "Says argv[0].",
                     "inputSchema": {"type": "object"}}],
                    "responses": {"argv0": "argv0"}})
            .to_string(),
        )
        .expect("scenario"),
    );
    let interpreter = venv.path().join("bin").join("python");
    std::os::unix::fs::symlink(server.program(), &interpreter).expect("symlink");
    for (command, path) in [
        (interpreter.display().to_string(), None),
        // A bare name, found on the server's PATH.
        (
            "python".to_owned(),
            Some(venv.path().join("bin").display().to_string()),
        ),
    ] {
        let mut project = Project::new(
            "passthrough",
            &[Server::Stdio("py", &server, command.clone())],
            "deny = [{ command = \"/bin/false\" }]",
        );
        project.path = path;
        let (_serve, client) = project.serve().await;
        let answer = call(&client, "py__argv0", json!({})).await;
        assert_ne!(answer.is_error, Some(true), "{command}: {answer:?}");
        let text = serde_json::to_string(&answer.content).expect("json");
        assert!(
            text.contains(&format!("argv0: {}", interpreter.display())),
            "{command}: the server's argv[0] is not the path it resolved to: {text}"
        );
    }
}

/// #245 review, finding 3: `doctor` reports excluded servers with their
/// reasons even when another server fails to start (criterion 1).
#[test]
fn con_006_doctor_reports_excluded_servers_when_another_fails() {
    let (a, b) = (mock("a"), mock("b"));
    let project = Project::new(
        "passthrough",
        &[
            Server::Stdio("a", &a, program(&a)),
            Server::Stdio("b", &b, program(&b)),
            Server::Stdio("dead", &a, "/nonexistent/escape-server".to_owned()),
        ],
        "deny = [{ name = \"b\" }]",
    );
    let doctor = project.callgate(&["doctor", "--json", "--timeout", "2s"]);
    let report: Value = serde_json::from_str(&doctor.stdout).expect("doctor --json");
    let servers = report["checks"]
        .as_array()
        .and_then(|checks| {
            checks
                .iter()
                .find(|check| check["name"] == json!("servers"))
        })
        .cloned()
        .unwrap_or_else(|| panic!("no servers check: {report:#}"));
    assert_eq!(servers["status"], json!("fail"), "{servers:#}");
    let message = servers["message"].as_str().unwrap_or_default();
    for part in ["dead", "`b`", "excluded by [servers]", "deny entry"] {
        assert!(message.contains(part), "{part}: {message}");
    }
    assert!(
        servers["fix"]
            .as_str()
            .unwrap_or_default()
            .contains("[servers]"),
        "{servers:#}"
    );
    assert!(untouched(&b));
}

/// URLs match by origin with an optional path prefix on segment
/// boundaries: the exact URL and the bare origin match; a prefix that ends
/// inside a segment, or another port, does not.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_urls_match_by_origin_and_path_segments() {
    let web = mock("web");
    let (_process, url) = http_server(&web).await;
    let other_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("addr").port()
    };
    let host = origin(&url);
    let cut_segment = url.trim_end_matches('/').trim_end_matches("mcp").to_owned() + "mc";
    for (entry, allowed) in [
        (url.clone(), true),
        (host.clone(), true),
        (cut_segment, false),
        (format!("http://127.0.0.1:{other_port}/mcp"), false),
    ] {
        let project = Project::new(
            "passthrough",
            &[Server::Http("web", url.clone(), Some(&web))],
            &format!("allow = [{{ url = {entry:?} }}]"),
        );
        let (_serve, client) = project.serve().await;
        let listed = names(&client).await;
        assert_eq!(
            listed.contains(&"web__ping".to_owned()),
            allowed,
            "entry {entry}: {listed:?}"
        );
        if !allowed {
            assert_not_allowed(&call(&client, "web__ping", json!({})).await);
        }
    }
}

/// A redirect is followed only to a URL that passes both lists; otherwise
/// the request fails with `not_allowed`, and the target receives nothing.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_a_redirect_to_an_excluded_url_is_refused() {
    let target = mock("target");
    let (_process, target_url) = http_server(&target).await;
    let redirector = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let redirect_url = format!("http://{}/mcp", redirector.local_addr().expect("addr"));
    let location = target_url.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = redirector.accept().await else {
                return;
            };
            let location = location.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 8192];
                let _ = stream.read(&mut buffer).await;
                let answer = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            });
        }
    });
    let project = Project::new(
        "passthrough",
        &[Server::Http("web", redirect_url.clone(), None)],
        &format!("allow = [{{ url = {redirect_url:?} }}]"),
    );
    let (_serve, client) = project.serve().await;
    let listed = names(&client).await;
    assert!(!listed.contains(&"web__ping".to_owned()), "{listed:?}");
    assert_not_allowed(&call(&client, "web__ping", json!({})).await);
    // The test started the target's process itself, which the mock records
    // as `process/start`: what must be missing is any request to it.
    let reached: Vec<_> = target
        .requests()
        .into_iter()
        .filter(|request| request.method != "process/start")
        .collect();
    assert!(
        reached.is_empty(),
        "the redirect target was reached: {reached:?}"
    );
}

/// An HTTP front for the server at `backend` (`http://host:port/path`): it
/// passes every request on, unless `redirect` is set, when a `tools/call`
/// gets a 307 to `location` instead. Its URL, and the switch.
async fn switching_front(
    backend: String,
    location: String,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let rest = backend.strip_prefix("http://").expect("http");
    let (address, path) = rest.split_once('/').expect("a path");
    let (address, path) = (address.to_owned(), format!("/{path}"));
    let url = format!("http://{}{path}", listener.local_addr().expect("addr"));
    let redirect = std::sync::Arc::new(AtomicBool::new(false));
    let switch = redirect.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            let (address, location, redirect) =
                (address.clone(), location.clone(), redirect.clone());
            tokio::spawn(async move {
                // The request's head, then its body by its Content-Length.
                let mut request = Vec::new();
                let mut buffer = [0u8; 8192];
                let head_end = loop {
                    let Ok(n) = client.read(&mut buffer).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..n]);
                    if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let head = String::from_utf8_lossy(&request[..head_end]).to_lowercase();
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while request.len() < head_end + length {
                    let Ok(n) = client.read(&mut buffer).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..n]);
                }
                let body = String::from_utf8_lossy(&request[head_end..]);
                if redirect.load(Ordering::SeqCst) && body.contains("\"tools/call\"") {
                    let answer = format!(
                        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = client.write_all(answer.as_bytes()).await;
                    return;
                }
                let Ok(mut server) = tokio::net::TcpStream::connect(&address).await else {
                    return;
                };
                if server.write_all(&request).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    (url, switch)
}

/// CON-006, the architect's answer on #245: a redirect after the start is
/// refused per request, as an oversized answer is. The call it ends fails
/// with `server_unavailable` and `details.cause: "not_allowed"`, nothing
/// reaches the target, the journal records that call as failed with that
/// code, and the connection goes on: the next call that is not redirected
/// works.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_a_redirect_after_the_start_fails_only_that_call() {
    use std::sync::atomic::Ordering;
    let web = mock("web");
    let (_web_process, web_url) = http_server(&web).await;
    let target = mock("target");
    let (_target_process, target_url) = http_server(&target).await;
    let (front_url, redirect) = switching_front(web_url, target_url).await;
    let project = Project::new(
        "passthrough",
        &[Server::Http("web", front_url.clone(), Some(&web))],
        &format!("allow = [{{ url = {front_url:?} }}]"),
    );
    let (_serve, client) = project.serve().await;

    let first = call(&client, "web__ping", json!({})).await;
    assert_ne!(first.is_error, Some(true), "the first call: {first:?}");

    redirect.store(true, Ordering::SeqCst);
    assert_not_allowed(&call(&client, "web__ping", json!({})).await);
    let recorded = project.newest_call();
    assert_eq!(
        recorded["result"]["status"],
        json!("failed"),
        "{recorded:#}"
    );
    assert_eq!(
        recorded["result"]["error_code"],
        json!("server_unavailable"),
        "{recorded:#}"
    );

    // The connection goes on.
    redirect.store(false, Ordering::SeqCst);
    let after = call(&client, "web__ping", json!({})).await;
    assert_ne!(after.is_error, Some(true), "the call after: {after:?}");
    let reached: Vec<_> = target
        .requests()
        .into_iter()
        .filter(|request| request.method != "process/start")
        .collect();
    assert!(
        reached.is_empty(),
        "the redirect target was reached: {reached:?}"
    );
}

/// Reads one HTTP request from `stream`, its head and its body by its
/// `Content-Length`: its bytes, and where the body begins.
async fn whole_request(stream: &mut tokio::net::TcpStream) -> Option<(Vec<u8>, usize)> {
    let mut request = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut end = None;
    loop {
        if end.is_none()
            && let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let head = String::from_utf8_lossy(&request[..at]).to_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            end = Some((at + 4, at + 4 + length));
        }
        if let Some((body, end)) = end
            && request.len() >= end
        {
            return Some((request, body));
        }
        let read = stream.read(&mut buffer).await.ok()?;
        if read == 0 {
            return None;
        }
        request.extend_from_slice(&buffer[..read]);
    }
}

/// A place no request may reach: its URL, and how many connections it got.
async fn off_limits() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
    let reached = std::sync::Arc::new(AtomicUsize::new(0));
    let count = reached.clone();
    tokio::spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    (url, reached)
}

/// Which requests [`redirecting_front`] answers with its redirect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Redirected {
    /// Each `tools/call`, once the server behind the front has answered it
    /// when `ran`, or without passing it on.
    Call { ran: bool },
    /// Each `tools/list`, not passed on.
    Listing,
    /// Every request, the handshake's first, none passed on.
    Handshake,
}

/// An HTTP front for the server at `backend` that answers the requests
/// `redirected` names with `status` and `Location: {location}` while its
/// switch is on, and passes every other request on. Its URL, and the
/// switch, on at first.
async fn redirecting_front(
    backend: &str,
    location: String,
    status: u16,
    redirected: Redirected,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let rest = backend.strip_prefix("http://").expect("http").to_owned();
    let (address, path) = rest.split_once('/').expect("a path");
    let url = format!("http://{}/{path}", listener.local_addr().expect("addr"));
    let address = address.to_owned();
    let on = std::sync::Arc::new(AtomicBool::new(true));
    let switch = on.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let (address, location, on) = (address.clone(), location.clone(), on.clone());
            tokio::spawn(async move {
                let Some((request, body)) = whole_request(&mut client).await else {
                    return;
                };
                let method = serde_json::from_slice::<Value>(&request[body..])
                    .ok()
                    .and_then(|message| message["method"].as_str().map(str::to_owned))
                    .unwrap_or_default();
                let redirect = on.load(Ordering::SeqCst)
                    && match redirected {
                        Redirected::Call { .. } => method == "tools/call",
                        Redirected::Listing => method == "tools/list",
                        Redirected::Handshake => true,
                    };
                if !redirect || redirected == (Redirected::Call { ran: true }) {
                    let Ok(mut server) = tokio::net::TcpStream::connect(&address).await else {
                        return;
                    };
                    if server.write_all(&request).await.is_err() {
                        return;
                    }
                    if !redirect {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                        return;
                    }
                    // The server's answer has begun: it ran the call.
                    let mut answer = [0u8; 8192];
                    if !matches!(server.read(&mut answer).await, Ok(read) if read > 0) {
                        return;
                    }
                }
                let answer = format!(
                    "HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = client.write_all(answer.as_bytes()).await;
            });
        }
    });
    (url, switch)
}

/// How many `tools/call` requests `mock` got.
fn calls_run(mock: &StdioMock) -> usize {
    mock.requests()
        .iter()
        .filter(|request| request.method == "tools/call")
        .count()
}

/// All the text of `result`'s content.
fn shown(result: &CallToolResult) -> String {
    serde_json::to_string(&result.content).expect("json")
}

/// Asserts a request that a redirect ended is `server_unavailable`, with
/// the cause `not_allowed` for a 307 or a 308, which say the request was
/// not handled there, and with no cause for any other status (#792).
#[track_caller]
fn assert_ended_by(status: u16, result: &CallToolResult) {
    if matches!(status, 307 | 308) {
        assert_not_allowed(result);
        return;
    }
    assert_eq!(result.is_error, Some(true), "{status}: {result:?}");
    let structured = result.structured_content.clone().unwrap_or_default();
    assert_eq!(
        structured["code"],
        json!("server_unavailable"),
        "{status}: {structured:#}"
    );
    assert_eq!(
        structured["details"]["cause"],
        Value::Null,
        "{status}: {structured:#}"
    );
}

/// #792, criteria 1 to 3: a server's redirect of a call to a URL the lists
/// refuse. A 301, 302 or 303 says nothing of whether the call was run, and
/// here the server ran it: the model is told of the redirect, never that
/// the call was not made, and the journal names no cause for it. A 307 or
/// a 308 says the request was not handled there: `not_allowed`, not made.
/// The refused URL gets no request for any of the five, and the connection
/// goes on.
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread")]
async fn con_006_792_a_redirected_call_is_said_not_made_only_for_a_307_or_a_308(
    #[values(301, 302, 303, 307, 308)] status: u16,
) {
    use std::sync::atomic::Ordering;
    let ran = !matches!(status, 307 | 308);
    let web = mock("web");
    let (_process, web_url) = http_server(&web).await;
    let (refused_url, reached) = off_limits().await;
    let (front_url, redirect) =
        redirecting_front(&web_url, refused_url, status, Redirected::Call { ran }).await;
    let project = Project::new(
        "passthrough",
        &[Server::Http("web", front_url.clone(), Some(&web))],
        &format!("allow = [{{ url = {front_url:?} }}]"),
    );
    let (_serve, client) = project.serve().await;

    let ended = call(&client, "web__ping", json!({})).await;
    assert_eq!(calls_run(&web), usize::from(ran), "{status}");
    assert_ended_by(status, &ended);
    let text = shown(&ended);
    assert_eq!(text.contains("was not made"), !ran, "{status}: {text}");
    assert!(text.contains("redirect"), "{status}: {text}");
    let recorded = project.newest_call();
    let result = &recorded["result"];
    assert_eq!(result["status"], json!("failed"), "{status}: {recorded:#}");
    assert_eq!(
        result["error_code"],
        json!("server_unavailable"),
        "{status}: {recorded:#}"
    );
    let cause = if ran {
        Value::Null
    } else {
        json!("not_allowed")
    };
    assert_eq!(result["cause"], cause, "{status}: {recorded:#}");

    redirect.store(false, Ordering::SeqCst);
    let after = call(&client, "web__ping", json!({})).await;
    assert_ne!(after.is_error, Some(true), "{status}: after: {after:?}");
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "{status}: the refused URL was reached"
    );
}

/// #792, criterion 3: a script's report of such a call. "outcome unknown"
/// for a 301, 302 or 303, after which the server may have run it (here it
/// did); not for a 307 or a 308.
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread")]
async fn con_006_792_a_scripts_report_says_a_redirected_calls_outcome_is_unknown(
    #[values(301, 302, 303, 307, 308)] status: u16,
) {
    use std::sync::atomic::Ordering;
    let ran = !matches!(status, 307 | 308);
    let web = mock("web");
    let (_process, web_url) = http_server(&web).await;
    let (refused_url, reached) = off_limits().await;
    let (front_url, _redirect) =
        redirecting_front(&web_url, refused_url, status, Redirected::Call { ran }).await;
    let project = Project::new(
        "code",
        &[Server::Http("web", front_url.clone(), Some(&web))],
        &format!("allow = [{{ url = {front_url:?} }}]"),
    );
    let (_serve, client) = project.serve().await;

    let run = call(&client, "execute_code", json!({"code": "web.ping()\n"})).await;
    assert_eq!(calls_run(&web), usize::from(ran), "{status}");
    assert_eq!(run.is_error, Some(true), "{status}: {run:?}");
    let text = shown(&run);
    assert_eq!(text.contains("was not made"), !ran, "{status}: {text}");
    assert_eq!(text.contains("outcome unknown"), ran, "{status}: {text}");
    let structured = run.structured_content.clone().unwrap_or_default();
    let reported = &structured["details"]["calls"][0];
    assert_eq!(
        reported["status"],
        json!("failed"),
        "{status}: {structured:#}"
    );
    assert_eq!(
        reported["outcome"] == json!("unknown"),
        ran,
        "{status}: {structured:#}"
    );
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "{status}: the refused URL was reached"
    );
}

/// #792, criterion 4: the same redirects of a `tools/list` and of the
/// handshake, which are not calls. The server's tools are not offered, a
/// call to one is refused with the cause `not_allowed` for a 307 or a 308
/// only, and is not sent; the refused URL gets no request.
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread")]
async fn con_006_792_a_redirected_listing_or_handshake_is_not_allowed_only_for_a_307_or_a_308(
    #[values(Redirected::Listing, Redirected::Handshake)] redirected: Redirected,
    #[values(301, 302, 303, 307, 308)] status: u16,
) {
    use std::sync::atomic::Ordering;
    let web = mock("web");
    let (_process, web_url) = http_server(&web).await;
    let (refused_url, reached) = off_limits().await;
    let (front_url, _redirect) = redirecting_front(&web_url, refused_url, status, redirected).await;
    let project = Project::new(
        "passthrough",
        &[Server::Http("web", front_url.clone(), Some(&web))],
        &format!("allow = [{{ url = {front_url:?} }}]"),
    );
    let (_serve, client) = project.serve().await;

    let listed = names(&client).await;
    assert!(listed.is_empty(), "{redirected:?}, {status}: {listed:?}");
    assert_ended_by(status, &call(&client, "web__ping", json!({})).await);
    assert_eq!(calls_run(&web), 0, "{redirected:?}, {status}");
    let recorded = project.newest_call();
    assert_eq!(
        recorded["result"]["status"],
        json!("rejected"),
        "{redirected:?}, {status}: {recorded:#}"
    );
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "{redirected:?}, {status}: the refused URL was reached"
    );
}

/// RUSTSEC-2026-0592 (#282; ruling on #282): `url` before 2.5.9 overflowed
/// the stack in `Url::origin()` on a nested `blob:` URL, and the HTTP
/// client's redirect policy calls `origin()` on a redirect's target, which
/// a downstream server chooses. A server that redirects a call to such a
/// URL, nested once and 3,000 times, with and without server lists: the
/// call fails cleanly with `server_unavailable`, nothing past the redirect
/// is reached, and `serve` keeps answering.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_a_redirect_to_a_nested_blob_url_fails_only_that_call() {
    use std::sync::atomic::Ordering;
    for depth in [1, 3000] {
        for listed in [false, true] {
            let web = mock("web");
            let (_web_process, web_url) = http_server(&web).await;
            let location = format!("{}http://127.0.0.1:9/mcp", "blob:".repeat(depth));
            let (front_url, redirect) = switching_front(web_url, location).await;
            let lists = if listed {
                format!("allow = [{{ url = {front_url:?} }}]")
            } else {
                String::new()
            };
            let project = Project::new(
                "passthrough",
                &[Server::Http("web", front_url.clone(), Some(&web))],
                &lists,
            );
            let (mut serve, client) = project.serve().await;
            let case = format!("depth {depth}, lists {listed}");

            redirect.store(true, Ordering::SeqCst);
            let refused = call(&client, "web__ping", json!({})).await;
            assert_eq!(refused.is_error, Some(true), "{case}: {refused:?}");
            let structured = refused.structured_content.clone().unwrap_or_default();
            assert_eq!(
                structured["code"],
                json!("server_unavailable"),
                "{case}: {structured:#}"
            );

            // `serve` is alive and keeps answering.
            redirect.store(false, Ordering::SeqCst);
            let after = call(&client, "web__ping", json!({})).await;
            assert_ne!(
                after.is_error,
                Some(true),
                "{case}: the call after: {after:?}"
            );
            assert!(
                serve.try_wait().expect("serve's status").is_none(),
                "{case}: serve exited"
            );
        }
    }
}

/// #245 review, R1: another spelling of a denied origin does not reach the
/// server. An IPv4-mapped IPv6 address is its IPv4 address, and one
/// trailing dot of a host name goes, so the server is excluded and never
/// contacted.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_another_spelling_of_a_denied_origin_is_excluded() {
    for (spelled, denied) in [
        ("[::ffff:127.0.0.1]", "127.0.0.1"),
        ("localhost.", "localhost"),
    ] {
        let web = mock("web");
        let (_process, url) = http_server(&web).await;
        let port = origin(&url).rsplit(':').next().expect("a port").to_owned();
        let spelled_url = url.replacen("127.0.0.1", spelled, 1);
        let project = Project::new(
            "passthrough",
            &[Server::Http("web", spelled_url.clone(), None)],
            &format!("deny = [{{ url = \"http://{denied}:{port}\" }}]"),
        );
        let (_serve, client) = project.serve().await;
        let listed = names(&client).await;
        assert!(
            !listed.contains(&"web__ping".to_owned()),
            "{spelled_url}: {listed:?}"
        );
        assert_not_allowed(&call(&client, "web__ping", json!({})).await);
        let reached: Vec<_> = web
            .requests()
            .into_iter()
            .filter(|request| request.method != "process/start")
            .collect();
        assert!(
            reached.is_empty(),
            "{spelled_url} reached the server: {reached:?}"
        );
    }
}

/// A server on `/mcp` that answers every request with a 307 to `location`
/// on its own origin, and records the path of each request for anything
/// else. Its URL, and the paths it saw elsewhere.
async fn same_origin_redirector(
    location: &'static str,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("addr"));
    let elsewhere = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = elsewhere.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 8192];
                let n = stream.read(&mut buffer).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buffer[..n]).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                let answer = if path == "/mcp" {
                    format!(
                        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    seen.lock().unwrap_or_else(|p| p.into_inner()).push(path);
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                };
                let _ = stream.write_all(answer.as_bytes()).await;
            });
        }
    });
    (format!("{origin}/mcp"), elsewhere)
}

/// #245 review, R1 and finding 4: a same-origin 307 is checked as any
/// redirect is. One to a path outside the allowed prefix is refused, and
/// so is one to an encoded spelling of a denied path (`/%61dmin` is
/// `/admin`). Nothing is sent to the target.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_a_same_origin_redirect_out_of_bounds_is_refused() {
    for (location, lists) in [
        ("/other/mcp", "allow = [{ url = \"ORIGIN/mcp\" }]"),
        ("/%61dmin/mcp", "deny = [{ url = \"ORIGIN/admin\" }]"),
    ] {
        let (url, elsewhere) = same_origin_redirector(location).await;
        let origin = origin(&url);
        let project = Project::new(
            "passthrough",
            &[Server::Http("web", url.clone(), None)],
            &lists.replace("ORIGIN", &origin),
        );
        let (_serve, client) = project.serve().await;
        assert!(names(&client).await.is_empty(), "{location}");
        assert_not_allowed(&call(&client, "web__ping", json!({})).await);
        let seen = elsewhere.lock().unwrap_or_else(|p| p.into_inner()).clone();
        assert!(seen.is_empty(), "{location}: the target got {seen:?}");
    }
}

/// #245 review, finding 4: in code mode, an excluded server's tools are
/// neither described nor found: `get_tool` refuses with `not_allowed`, and
/// `search_tools` leaves them out.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_get_tool_and_search_tools_leave_an_excluded_server_out() {
    let (a, b) = (mock("a"), mock("b"));
    let project = Project::new(
        "code",
        &[
            Server::Stdio("a", &a, program(&a)),
            Server::Stdio("b", &b, program(&b)),
        ],
        "deny = [{ name = \"b\" }]",
    );
    let (_serve, client) = project.serve().await;
    assert_not_allowed(&call(&client, "get_tool", json!({"name": "b.ping"})).await);
    let found = call(&client, "search_tools", json!({"query": "ping"})).await;
    let text = serde_json::to_string(&found.content).expect("json");
    assert!(text.contains("a.ping"), "{text}");
    assert!(!text.contains("b.ping"), "{text}");
    assert!(untouched(&b));
}

// --- criteria 5 and 6: `check`, `tools` and no lists ------------------------------------------

/// `check` validates the lists: an entry with two kinds or none, a relative
/// command, a URL that is not one, an unknown key, and `[servers]` in an
/// included file are each refused at their line.
#[test]
fn con_006_check_refuses_bad_lists() {
    let dir = tempfile::tempdir().expect("dir");
    let refused = |text: &str, line: u32| {
        std::fs::write(dir.path().join("callgate.toml"), text).expect("write");
        let run = crate::support::callgate(dir.path(), &["check", "callgate.toml"]);
        crate::support::assert_invalid(&run, "callgate.toml", Some(line));
    };
    let head = "version = 1\n\n[server.a]\ncommand = \"/bin/true\"\n\n[servers]\n";
    refused(
        &format!("{head}allow = [{{ name = \"a\", command = \"/bin/true\" }}]\n"),
        7,
    );
    refused(&format!("{head}allow = [{{}}]\n"), 7);
    refused(&format!("{head}deny = [{{ command = \"bin/true\" }}]\n"), 7);
    refused(&format!("{head}allow = [{{ url = \"not a url\" }}]\n"), 7);
    refused(
        &format!("{head}allow = [{{ name = \"a\" }}]\nblock = []\n"),
        8,
    );

    std::fs::write(
        dir.path().join("more.toml"),
        "[servers]\nallow = [{ name = \"a\" }]\n",
    )
    .expect("write the included file");
    std::fs::write(
        dir.path().join("callgate.toml"),
        "version = 1\ninclude = [\"more.toml\"]\n\n[server.a]\ncommand = \"/bin/true\"\n",
    )
    .expect("write");
    let run = crate::support::callgate(dir.path(), &["check", "callgate.toml"]);
    assert_eq!(
        run.code,
        Some(1),
        "[servers] in an included file: {}",
        run.stderr
    );
    assert!(run.stderr.contains("more.toml"), "{}", run.stderr);
}

/// Valid lists load; `check` warns, naming the server, for each configured
/// server they exclude.
#[test]
fn con_006_check_warns_for_an_excluded_server() {
    // `/bin/cat`: macOS has no `/bin/true` (#601).
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        dir.path().join("callgate.toml"),
        "version = 1\n\n[server.a]\ncommand = \"/bin/cat\"\n\n[server.b]\ncommand = \"/bin/cat\"\n\n\
         [servers]\nallow = [{ name = \"a\" }, { command = \"/bin/cat\" }, { url = \"https://example.test/mcp\" }]\n\
         deny  = [{ name = \"b\" }]\n",
    )
    .expect("write");
    let run = crate::support::callgate(dir.path(), &["check", "callgate.toml"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let warnings: Vec<&str> = run
        .stderr
        .lines()
        .filter(|l| l.contains("warning"))
        .collect();
    assert_eq!(warnings.len(), 1, "{}", run.stderr);
    assert!(warnings[0].contains('b'), "{}", run.stderr);
}

/// `callgate tools` leaves an excluded server out and says why.
#[test]
fn con_006_tools_leave_an_excluded_server_out() {
    let (a, b) = (mock("a"), mock("b"));
    let project = Project::new(
        "passthrough",
        &[
            Server::Stdio("a", &a, program(&a)),
            Server::Stdio("b", &b, program(&b)),
        ],
        "deny = [{ name = \"b\" }]",
    );
    let list = project.callgate(&["tools", "list", "--json"]);
    assert_eq!(list.code, Some(0), "{}", list.stderr);
    let listed: Value = serde_json::from_str(&list.stdout).expect("tools list --json");
    let text = listed.to_string();
    assert!(text.contains("a.ping"), "{text}");
    assert!(!text.contains("b.ping"), "{text}");
    let said = format!("{}{}", list.stdout, list.stderr);
    assert!(
        said.contains("not_allowed") || said.contains("not allowed"),
        "{said}"
    );
    assert!(untouched(&b));
}

/// With no `[servers]` table, or only a deny list, every other server is
/// allowed: today's behaviour.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_without_an_allow_list_every_other_server_is_allowed() {
    let (a, b) = (mock("a"), mock("b"));
    for lists in ["", "deny = [{ name = \"zzz\" }]"] {
        let project = Project::new(
            "passthrough",
            &[
                Server::Stdio("a", &a, program(&a)),
                Server::Stdio("b", &b, program(&b)),
            ],
            lists,
        );
        let (_serve, client) = project.serve().await;
        let listed = names(&client).await;
        assert!(
            listed.contains(&"a__ping".to_owned()) && listed.contains(&"b__ping".to_owned()),
            "{lists:?}: {listed:?}"
        );
    }
}

/// Criterion 7 (I4): a script cannot rewrite the config to change the
/// lists, and the excluded server stays excluded.
#[tokio::test(flavor = "multi_thread")]
async fn con_006_a_script_cannot_change_the_lists() {
    let (a, b) = (mock("a"), mock("b"));
    let project = Project::new(
        "code",
        &[
            Server::Stdio("a", &a, program(&a)),
            Server::Stdio("b", &b, program(&b)),
        ],
        "deny = [{ name = \"b\" }]",
    );
    let config = std::fs::read(project.dir.path().join("callgate.toml")).expect("config");
    let (_serve, client) = project.serve().await;
    let script = "try:\n    open(\"callgate.toml\", \"w\").write(\"version = 1\\n\")\nexcept Exception:\n    print(\"refused\")\n";
    call(&client, "execute_code", json!({"code": script})).await;
    assert_eq!(
        std::fs::read(project.dir.path().join("callgate.toml")).expect("config"),
        config
    );
    assert_not_allowed(
        &call(
            &client,
            "call_tool",
            json!({"tool": "b.ping", "arguments": {}}),
        )
        .await,
    );
}
