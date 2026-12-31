//! CON-001 (#475): callgate on a machine with no CA roots, as in a minimal
//! container image.
//!
//! - Criterion 1: a config that reaches no `https://` host starts, lists
//!   and serves calls.
//! - Criterion 2: what is configured to reach an `https://` host fails with
//!   an error that says no CA roots were found and names `SSL_CERT_FILE`,
//!   where an unreachable host fails: a server is left out of the listing
//!   and the others work, `doctor` reports it, an approval request is not
//!   delivered, and spans are not sent. `builder error` reaches nobody.
//!   (callgate has no OAuth client yet: CRD-004.)
//! - Criterion 3: each `https://` address here but one is one nothing
//!   listens on, so a callgate that brought roots of its own, or took any
//!   certificate, would say that it could not connect, and not that it has
//!   no roots. A variable that is set and gives no certificate is the same
//!   state (3b of the architect's 8242040958), and a proxy whose certificate
//!   nobody signed gets no request (3d, as corrected in 8242112114).
//!
//! The environment: callgate reads its roots from the places that
//! `SSL_CERT_FILE` and `SSL_CERT_DIR` name, and from the system's only when
//! neither is set. A test cannot empty the system's, so `SSL_CERT_DIR` names
//! an empty directory: callgate finds as many roots as in an image that has
//! none.

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_journal::EntryKind;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::tls::SelfSigned;
use callgate_testkit::{Client, HttpServer, MockServer, MockTool, Response, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::approval_flows::{self, call_in_background};
use crate::support::{ServeStderr, callgate_with_env, journal_entries};

const LIMIT: Duration = Duration::from_secs(30);

/// An `https://` address of this machine that nothing listens on.
const HTTPS: &str = "https://127.0.0.1:1";

/// The variables of a machine with no CA roots: `SSL_CERT_DIR` names an
/// empty directory, made in `dir`.
fn no_roots(dir: &Path) -> Vec<(&'static str, String)> {
    let empty = dir.join("no-roots");
    std::fs::create_dir_all(&empty).expect("an empty directory");
    vec![("SSL_CERT_DIR", empty.display().to_string())]
}

/// What is wrong with `said`, which must say that there are no CA roots and
/// what to set.
fn problems(what: &str, said: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    if !said.to_lowercase().contains("no ca roots") {
        wrong.push(format!(
            "{what}: it does not say \"no CA roots\" were found: {said:?}"
        ));
    }
    if !said.contains("SSL_CERT_FILE") {
        wrong.push(format!("{what}: it does not name SSL_CERT_FILE: {said:?}"));
    }
    // 3c: whether the variable is set is said.
    if !["is set", "is not set", "not set", "unset"]
        .iter()
        .any(|word| said.contains(word))
    {
        wrong.push(format!(
            "{what}: it does not say whether the variable is set: {said:?}"
        ));
    }
    if said.contains("builder error") {
        wrong.push(format!("{what}: it says `builder error`: {said:?}"));
    }
    wrong
}

/// A stdio server `svc` and an `http://` server `web`, in a config.
struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
    web: MockServer,
    http: HttpServer,
}

impl Setup {
    async fn new() -> Setup {
        let svc = StdioMock::new(
            &Scenario::from_json(
                &json!({"name": "svc",
                        "tools": [{"name": "ping", "description": "Answers pong.",
                                   "inputSchema": {"type": "object"}}],
                        "responses": {"ping": {"text": "pong"}}})
                .to_string(),
            )
            .expect("svc"),
        );
        let web = MockServer::builder("web")
            .tool(MockTool::new("fetch").respond(Response::text("page")))
            .build();
        let http = web.serve_http().await.expect("serve the HTTP mock");
        Setup {
            dir: tempfile::tempdir().expect("dir"),
            svc,
            web,
            http,
        }
    }

    /// The config of both servers, with `more` after them.
    fn config(&self, more: &str) {
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [server.svc]\ncommand = {:?}\nargs = {:?}\n\n[server.web]\nurl = {:?}\n\n{more}\n\
             [[rule]]\nid = \"reads\"\ntools = [\"svc.ping\", \"web.fetch\"]\nverdict = \"allow\"\n",
            format!("sqlite:{}", self.dir.path().join("journal.db").display()),
            self.svc.program().display().to_string(),
            self.svc.args(),
            self.http.url(),
        );
        callgate_testkit::home::write_config_with(
            &self.dir.path().join("callgate.toml"),
            &config,
            &[("web", &self.web)],
        );
    }
}

struct Served {
    client: Client,
    stderr: ServeStderr,
    _child: Child,
}

/// `serve --stdio` in `dir` with `env`. A `serve` that ends at its start
/// fails the test with what it wrote.
async fn serve(dir: &Path, env: &[(&str, String)]) -> Served {
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"))
        .envs(env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start callgate serve");
    let stderr = ServeStderr::default();
    stderr.keep(&mut child);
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
    .expect("handshake in time");
    let client = match client {
        Ok(client) => client,
        Err(error) => {
            // Its last words are read once it has ended.
            let _ = tokio::time::timeout(LIMIT, child.wait()).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            panic!(
                "`serve` did not start with no CA roots: {error}; it wrote {:#?}",
                stderr.lines_with("")
            )
        }
    };
    Served {
        client,
        stderr,
        _child: child,
    }
}

impl Served {
    /// The names `tools/list` gives, in order.
    async fn listed(&self) -> Vec<String> {
        let tools = tokio::time::timeout(LIMIT, self.client.list_all_tools())
            .await
            .expect("a listing in time")
            .expect("a listing");
        let mut names: Vec<String> = tools.iter().map(|tool| tool.name.to_string()).collect();
        names.sort();
        names
    }

    /// The answer to `tool` with `arguments`, as JSON.
    async fn call(&self, tool: &'static str, arguments: Value) -> Value {
        let Value::Object(arguments) = arguments else {
            unreachable!("an object")
        };
        let request = CallToolRequestParams::new(tool).with_arguments(arguments);
        let answer = tokio::time::timeout(LIMIT, self.client.call_tool(request))
            .await
            .expect("an answer in time")
            .expect("an answer");
        serde_json::to_value(answer).expect("JSON")
    }

    /// What is wrong with a call to each of `svc` and `web`.
    async fn both_answer(&self) -> Vec<String> {
        let mut wrong = Vec::new();
        for (tool, text) in [("svc__ping", "pong"), ("web__fetch", "page")] {
            let answer = self.call(tool, json!({})).await;
            if answer["isError"] == json!(true) || answer["content"][0]["text"] != text {
                wrong.push(format!("{tool} did not answer {text:?}: {answer}"));
            }
        }
        wrong
    }

    /// The first line on stderr that holds every one of `words`, waited for;
    /// or all of stderr, when none came.
    async fn line_with(&self, words: &[&str]) -> Result<String, String> {
        let started = Instant::now();
        loop {
            let lines = self.stderr.lines_with("");
            if let Some(line) = lines
                .iter()
                .find(|line| words.iter().all(|word| line.contains(word)))
            {
                return Ok(line.clone());
            }
            if started.elapsed() > LIMIT {
                return Err(format!(
                    "no line on stderr holds all of {words:?}: {lines:#?}"
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// What is wrong with stderr as a whole: `builder error`.
    fn no_builder_error(&self) -> Vec<String> {
        self.stderr
            .lines_with("builder error")
            .into_iter()
            .map(|line| format!("the operator is told `builder error`: {line:?}"))
            .collect()
    }
}

/// Criterion 1: with no CA roots, a config whose servers are a stdio one and
/// an `http://` one starts, lists both, and a call to each is answered. The
/// same where `SSL_CERT_FILE` is set and empty.
#[rstest::rstest]
#[case::no_roots_found(false)]
#[case::ssl_cert_file_is_empty(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_without_ca_roots_stdio_and_http_servers_work(#[case] empty_file: bool) {
    let setup = Setup::new().await;
    setup.config("");
    let env = if empty_file {
        vec![("SSL_CERT_FILE", String::new())]
    } else {
        no_roots(setup.dir.path())
    };
    let served = serve(setup.dir.path(), &env).await;
    let mut wrong = Vec::new();
    let listed = served.listed().await;
    if listed != ["svc__ping", "web__fetch"] {
        wrong.push(format!("the listing is not both servers': {listed:?}"));
    }
    wrong.extend(served.both_answer().await);
    wrong.extend(served.no_builder_error());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Criterion 2, a server: with no CA roots, the `https://` server is left
/// out of the listing with a warning that says why and what to set, and the
/// other two work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_without_ca_roots_an_https_server_is_left_out_and_says_why() {
    let setup = Setup::new().await;
    setup.config(&format!("[server.far]\nurl = \"{HTTPS}/mcp\"\n"));
    let served = serve(setup.dir.path(), &no_roots(setup.dir.path())).await;
    let mut wrong = Vec::new();
    let listed = served.listed().await;
    if listed != ["svc__ping", "web__fetch"] {
        wrong.push(format!("the listing is not the other two's: {listed:?}"));
    }
    wrong.extend(served.both_answer().await);
    match served.line_with(&["WARN", "far"]).await {
        Ok(line) => wrong.extend(problems("the warning of `far`", &line)),
        Err(none) => wrong.push(none),
    }
    wrong.extend(served.no_builder_error());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Criterion 2, `doctor`: the servers check fails on the `https://` server
/// with the same words, and has the other two as reached. As text and as
/// JSON.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_without_ca_roots_doctor_says_why_an_https_server_fails() {
    let setup = Setup::new().await;
    setup.config(&format!("[server.far]\nurl = \"{HTTPS}/mcp\"\n"));
    let home = tempfile::tempdir().expect("home");
    let env = no_roots(setup.dir.path());
    let env: Vec<(&str, &str)> = env.iter().map(|(name, v)| (*name, v.as_str())).collect();
    let mut wrong = Vec::new();
    let doctor = |args: &[&str]| callgate_with_env(setup.dir.path(), home.path(), &env, args);

    let run = doctor(&["doctor", "--json", "--timeout", "10s"]);
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", run.stdout, run.stderr));
    let servers = document["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|check| check["name"] == "servers"))
        .unwrap_or_else(|| panic!("no servers check: {document}"));
    if run.code != Some(1) || servers["status"] != "fail" {
        wrong.push(format!(
            "the servers check does not fail (exit {:?}): {servers}",
            run.code
        ));
    }
    wrong.extend(problems("doctor --json", &servers.to_string()));
    let message = servers["message"].as_str().unwrap_or_default();
    for name in ["svc", "web"] {
        if message.contains(&format!("{name}: ")) {
            wrong.push(format!("doctor --json: `{name}` failed too: {message:?}"));
        }
    }

    let run = doctor(&["doctor", "--timeout", "10s"]);
    let said = run
        .stdout
        .lines()
        .find(|line| line.split_whitespace().nth(1) == Some("servers"))
        .unwrap_or_default();
    wrong.extend(problems("doctor", said));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Criterion 2, the approval callback: with no CA roots and an `https://`
/// callback, `serve` starts and warns why and what to set. A request is not
/// delivered: its warning and its `approval_delivery_failed` record say the
/// same. A call that needs no approval is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_without_ca_roots_an_https_callback_fails_at_its_delivery() {
    let listen = free_address();
    let setup = approval_flows::Setup::new(
        "channels = [\"callback\"]\ntimeout = \"60s\"",
        &format!(
            "[approvals.callback]\nurl = \"{HTTPS}/approvals\"\nlisten = \"{listen}\"\n\
             secret = \"secret:approvals-callback\"\n"
        ),
    );
    let mut env = no_roots(setup.path());
    env.extend(
        approval_flows::Setup::env()
            .into_iter()
            .map(|(name, value)| (name, value.to_owned())),
    );
    let served = serve(setup.path(), &env).await;
    let mut wrong = Vec::new();
    match served.line_with(&["WARN", "callback"]).await {
        Ok(line) => wrong.extend(problems("the callback's warning at the start", &line)),
        Err(none) => wrong.push(none),
    }
    let asking = call_in_background(&served.client, "refund");
    match served.line_with(&["WARN", "was not delivered"]).await {
        Ok(line) => wrong.extend(problems("the warning of the delivery", &line)),
        Err(none) => wrong.push(none),
    }
    let answer = served
        .call("call_tool", json!({"tool": "svc.ping", "arguments": {}}))
        .await;
    if answer["isError"] == json!(true) {
        wrong.push(format!("a call that needs no approval failed: {answer}"));
    }
    if setup.received("refund") != 0 {
        wrong.push("the call was made with no approval".to_owned());
    }
    asking.abort();
    let failed: Vec<Value> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|entry| entry.kind == EntryKind::ApprovalDeliveryFailed)
        .map(|entry| entry.data)
        .collect();
    match failed.first() {
        Some(record) => wrong.extend(problems("the journal's record", &record.to_string())),
        None => wrong.push("no `approval_delivery_failed` in the journal".to_owned()),
    }
    wrong.extend(served.no_builder_error());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Criterion 2, the OTLP endpoint: with no CA roots and an `https://`
/// collector, `serve` starts and its calls are answered. The exporter warns
/// at the start, before any span is dropped, and the warning of the dropped
/// spans says why too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_without_ca_roots_an_https_collector_gets_no_spans_and_says_why() {
    let setup = Setup::new().await;
    setup.config(&format!("[telemetry]\notlp_endpoint = \"{HTTPS}\"\n"));
    let served = serve(setup.dir.path(), &no_roots(setup.dir.path())).await;
    let mut wrong = served.both_answer().await;
    match served.line_with(&["WARN", "dropped", "spans"]).await {
        Ok(line) => wrong.extend(problems("the warning of the dropped spans", &line)),
        Err(none) => wrong.push(none),
    }
    let warnings = served.stderr.lines_with("telemetry");
    match warnings.first() {
        Some(line) if !line.contains("dropped") => {
            wrong.extend(problems("the exporter's warning at the start", line));
        }
        _ => wrong.push(format!(
            "the exporter does not warn at the start: {warnings:?}"
        )),
    }
    wrong.extend(served.no_builder_error());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A loopback address whose port is free.
fn free_address() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
}

/// Every string in `value`.
fn strings(value: &Value) -> Vec<&str> {
    match value {
        Value::String(text) => vec![text],
        Value::Array(items) => items.iter().flat_map(strings).collect(),
        Value::Object(fields) => fields.values().flat_map(strings).collect(),
        _ => Vec::new(),
    }
}

/// `doctor` says the same of an `https://` callback and an `https://`
/// collector as of a server (point 1 of 8242040958): one of its strings
/// names each and says why, and what to set.
#[test]
fn con_001_without_ca_roots_doctor_says_why_of_the_callback_and_the_collector() {
    let listen = free_address();
    let setup = approval_flows::Setup::new(
        "channels = [\"callback\"]\ntimeout = \"60s\"",
        &format!(
            "[approvals.callback]\nurl = \"{HTTPS}/approvals\"\nlisten = \"{listen}\"\n\
             secret = \"secret:approvals-callback\"\n\n[telemetry]\notlp_endpoint = \"{HTTPS}\"\n"
        ),
    );
    let roots = no_roots(setup.path());
    let mut env = approval_flows::Setup::env();
    env.extend(roots.iter().map(|(name, value)| (*name, value.as_str())));
    let run = callgate_with_env(
        setup.path(),
        setup.path(),
        &env,
        &["doctor", "--json", "--timeout", "10s"],
    );
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", run.stdout, run.stderr));
    let mut wrong = Vec::new();
    for (what, names) in [
        ("the callback", ["callback", "approvals.callback"]),
        ("the collector", ["telemetry", "otlp_endpoint"]),
    ] {
        let said = strings(&document);
        let told = said.iter().any(|text| {
            names.iter().any(|name| text.contains(name)) && problems(what, text).is_empty()
        });
        if !told {
            wrong.push(format!(
                "doctor does not say of {what} that there are no CA roots: {document}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What a variable names, in the row below: nothing of it may be said.
const NAMED: &str = "CANARY-roots";

/// 3b and 3c of 8242040958: a variable that is set and gives no certificate
/// is a machine with no roots. The stdio and `http://` servers work, and the
/// `https://` server's warning says that this variable is set. It repeats
/// neither the variable's value nor what the file holds.
#[rstest::rstest]
#[case::a_file_that_is_not_there("SSL_CERT_FILE", None)]
#[case::a_file_with_no_certificate("SSL_CERT_FILE", Some(false))]
#[case::a_directory_that_is_not_there("SSL_CERT_DIR", None)]
#[case::a_directory_with_no_certificate("SSL_CERT_DIR", Some(true))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_a_roots_variable_that_gives_no_certificate_is_no_roots(
    #[case] variable: &'static str,
    #[case] directory: Option<bool>,
) {
    let setup = Setup::new().await;
    setup.config(&format!("[server.far]\nurl = \"{HTTPS}/mcp\"\n"));
    let path = setup.dir.path().join(NAMED);
    let words = format!("{NAMED}: no certificate is here\n");
    match directory {
        None => {}
        Some(false) => std::fs::write(&path, words).expect("a file"),
        Some(true) => {
            std::fs::create_dir(&path).expect("a directory");
            std::fs::write(path.join("readme.pem"), words).expect("a file");
        }
    }
    let env = [(variable, path.display().to_string())];
    let served = serve(setup.dir.path(), &env).await;
    let mut wrong = Vec::new();
    let listed = served.listed().await;
    if listed != ["svc__ping", "web__fetch"] {
        wrong.push(format!("the listing is not the other two's: {listed:?}"));
    }
    wrong.extend(served.both_answer().await);
    match served.line_with(&["WARN", "far"]).await {
        Ok(line) => {
            wrong.extend(problems("the warning of `far`", &line));
            // `SSL_CERT_FILE` and `SSL_CERT_DIR` are each said to be set
            // or not, with or without backticks.
            if !line
                .replace('`', "")
                .contains(&format!("{variable} is set"))
            {
                wrong.push(format!("it does not say \"{variable} is set\": {line:?}"));
            }
            if line.contains(NAMED) {
                wrong.push(format!("it repeats what {variable} names: {line:?}"));
            }
        }
        Err(none) => wrong.push(none),
    }
    wrong.extend(served.no_builder_error());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// 3d, as corrected in 8242112114: with no CA roots, an `http://` server
/// reached through a proxy whose certificate nobody signed. callgate opens
/// TLS to the proxy, takes no certificate, and sends it nothing: the call
/// fails. With the same variables but the proxy's, the same server answers.
/// The mutant it is for: the client made where there are no roots accepts
/// any certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_without_ca_roots_an_https_proxy_is_not_trusted() {
    let setup = Setup::new().await;
    setup.config("");
    let mut env = no_roots(setup.dir.path());
    let mut wrong = Vec::new();

    let served = serve(setup.dir.path(), &env).await;
    for problem in served.both_answer().await {
        wrong.push(format!("without a proxy: {problem}"));
    }
    drop(served);

    let proxy = SelfSigned::start().await;
    env.push(("HTTP_PROXY", proxy.url()));
    let served = serve(setup.dir.path(), &env).await;
    let answer = served.call("web__fetch", json!({})).await;
    if answer["isError"] != json!(true) {
        wrong.push(format!("the call through the proxy went on: {answer}"));
    }
    let seen = proxy.seen();
    // A proxy that nothing connected to would show nothing.
    if seen.connections == 0 {
        wrong.push("callgate did not connect to the proxy".to_owned());
    }
    if seen.handshakes != 0 || seen.requests != 0 {
        wrong.push(format!("the proxy's certificate was accepted: {seen:?}"));
    }
    wrong.extend(served.no_builder_error());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// 3c of 8242040958: the server's warning, the callback's, the exporter's
/// and `doctor` say one and the same text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_without_ca_roots_every_place_says_the_same_text() {
    const TEXT: &str = "no CA roots were found, so no `https://` host's certificate can be \
                        checked: `SSL_CERT_FILE` is not set, `SSL_CERT_DIR` is set. Install the \
                        system's CA certificates, or set `SSL_CERT_FILE` to a PEM file of them";
    let listen = free_address();
    let setup = approval_flows::Setup::new(
        "channels = [\"callback\"]\ntimeout = \"60s\"",
        &format!(
            "[approvals.callback]\nurl = \"{HTTPS}/approvals\"\nlisten = \"{listen}\"\n\
             secret = \"secret:approvals-callback\"\n\n[telemetry]\notlp_endpoint = \"{HTTPS}\"\n\n\
             [server.far]\nurl = \"{HTTPS}/mcp\"\n"
        ),
    );
    let mut env = no_roots(setup.path());
    env.extend(
        approval_flows::Setup::env()
            .into_iter()
            .map(|(name, value)| (name, value.to_owned())),
    );
    let mut wrong = Vec::new();
    let served = serve(setup.path(), &env).await;
    // In code mode the servers are listed when their tools are asked for.
    served.call("search_tools", json!({"query": "ping"})).await;
    for place in ["callback", "telemetry", "far"] {
        if let Err(none) = served.line_with(&["WARN", place, TEXT]).await {
            wrong.push(none);
        }
    }
    drop(served);

    let env: Vec<(&str, &str)> = env.iter().map(|(name, v)| (*name, v.as_str())).collect();
    let run = callgate_with_env(
        setup.path(),
        setup.path(),
        &env,
        &["doctor", "--json", "--timeout", "10s"],
    );
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", run.stdout, run.stderr));
    for (check, times) in [("config", 2), ("servers", 1)] {
        let message = document["checks"]
            .as_array()
            .and_then(|checks| checks.iter().find(|found| found["name"] == check))
            .and_then(|found| found["message"].as_str())
            .unwrap_or_default();
        if message.matches(TEXT).count() != times {
            wrong.push(format!(
                "doctor's {check} check does not say it {times} times: {message:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
