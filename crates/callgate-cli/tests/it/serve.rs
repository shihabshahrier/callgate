//! EXP-001: the MCP front end, `callgate serve`, over stdio and stateless
//! Streamable HTTP. It serves 2026-07-28 clients (`server/discover`, no
//! sessions) and falls back for 2025-11-25 clients (`initialize`, a
//! session); two replicas behind a round-robin balancer serve one client's
//! requests interchangeably.
//!
//! Assumptions proposed on #19: `--http <addr>` writes `listening <url>` as
//! its first stdout line; closing stdin stops `--stdio`. The official
//! conformance suite runs from `conformance/mcp/` once its scope is settled
//! there.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::balancer::RoundRobin;
use callgate_testkit::{Client, Revision, connect_http};
use rmcp::RoleClient;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use rstest::rstest;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(20);

/// The smallest valid config: no servers.
const CONFIG: &str = "version = 1\n";

/// `callgate serve <args>` in `dir`, with the same clean environment as the
/// other end-to-end tests.
fn serve_command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command
        .arg("serve")
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("NO_COLOR", "1")
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("USERPROFILE", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

/// A directory holding `callgate.toml` with `config`.
fn config_dir(config: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("temporary directory");
    callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), config);
    dir
}

/// A running `callgate serve --http 127.0.0.1:0`.
struct HttpServe {
    child: Child,
    url: String,
    _dir: tempfile::TempDir,
}

impl HttpServe {
    async fn start(config: &str) -> HttpServe {
        let dir = config_dir(config);
        let mut child = serve_command(dir.path(), &["--http", "127.0.0.1:0"])
            .spawn()
            .expect("start callgate serve");
        let stdout = child.stdout.take().expect("stdout");
        let mut lines = BufReader::new(stdout).lines();
        let first = tokio::time::timeout(LIMIT, lines.next_line())
            .await
            .expect("callgate serve announces its address in time")
            .expect("read stdout");
        let Some(line) = first else {
            let mut stderr = String::new();
            let _ = child
                .stderr
                .take()
                .expect("stderr")
                .read_to_string(&mut stderr)
                .await;
            panic!(
                "callgate serve --http exited before announcing its address ({:?}):\n{stderr}",
                child.try_wait()
            );
        };
        let url = line
            .strip_prefix("listening ")
            .unwrap_or_else(|| panic!("the first stdout line is `listening <url>`, got {line:?}"))
            .to_owned();
        assert!(url.starts_with("http://127.0.0.1:"), "{url}");
        // Keep draining stdout so the server never blocks on a full pipe.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        HttpServe {
            child,
            url,
            _dir: dir,
        }
    }

    /// The URL without its path, for the balancer.
    fn base(&self) -> String {
        let after_scheme = &self.url["http://".len()..];
        let end = after_scheme.find('/').unwrap_or(after_scheme.len());
        format!("http://{}", &after_scheme[..end])
    }

    /// The path of the MCP endpoint, for example `/mcp`.
    fn path(&self) -> String {
        self.url[self.base().len()..].to_owned()
    }
}

impl Drop for HttpServe {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

async fn connect(url: &str, revision: Revision) -> Client {
    tokio::time::timeout(LIMIT, connect_http(url, revision))
        .await
        .expect("connected in time")
        .unwrap_or_else(|error| panic!("{} handshake with callgate: {error}", revision.as_str()))
}

fn negotiated(client: &Client) -> String {
    client
        .peer_info()
        .expect("server info")
        .protocol_version
        .to_string()
}

#[rstest]
#[case::stateless_2026(Revision::V2026_07_28)]
#[case::session_2025(Revision::V2025_11_25)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_001_http_serves_both_revisions(#[case] revision: Revision) {
    let serve = HttpServe::start(CONFIG).await;

    let client = connect(&serve.url, revision).await;
    for _ in 0..3 {
        tokio::time::timeout(LIMIT, client.list_all_tools())
            .await
            .expect("in time")
            .expect("tools/list");
    }

    assert_eq!(negotiated(&client), revision.as_str());
}

#[rstest]
#[case::stateless_2026(Revision::V2026_07_28)]
#[case::session_2025(Revision::V2025_11_25)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_001_stdio_serves_both_revisions(#[case] revision: Revision) {
    let dir = config_dir(CONFIG);
    let mut child = serve_command(dir.path(), &["--stdio"])
        .spawn()
        .expect("start callgate serve");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let client = tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle((), transport, revision.lifecycle()),
    )
    .await
    .expect("handshake in time")
    .unwrap_or_else(|error| {
        panic!(
            "{} handshake with callgate --stdio: {error}",
            revision.as_str()
        )
    });

    tokio::time::timeout(LIMIT, client.list_all_tools())
        .await
        .expect("in time")
        .expect("tools/list");
    assert_eq!(negotiated(&client), revision.as_str());

    // Closing stdin is how a client ends a stdio server: a clean exit.
    drop(client);
    let status = tokio::time::timeout(LIMIT, child.wait())
        .await
        .expect("callgate serve --stdio exits when its stdin closes")
        .expect("wait");
    assert_eq!(status.code(), Some(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_001_stdio_keeps_stdout_for_protocol_messages() {
    // Anything but JSON-RPC on stdout breaks a stdio client: logs belong on
    // stderr.
    let dir = config_dir(CONFIG);
    let mut child = serve_command(dir.path(), &["--stdio"])
        .spawn()
        .expect("start callgate serve");
    let mut stdin = child.stdin.take().expect("stdin");
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;
    stdin
        .write_all(format!("{initialize}\n").as_bytes())
        .await
        .expect("write");
    stdin.flush().await.expect("flush");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let first = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("an answer in time")
        .expect("read")
        .expect("a line");
    drop(stdin);
    let rest = tokio::time::timeout(LIMIT, async {
        let mut rest = Vec::new();
        while let Ok(Some(line)) = lines.next_line().await {
            rest.push(line);
        }
        rest
    })
    .await
    .expect("stdout closes after stdin does");

    for line in std::iter::once(&first).chain(rest.iter()) {
        let message: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|_| panic!("a stdout line is not JSON-RPC: {line:?}"));
        assert_eq!(message["jsonrpc"], "2.0", "{line}");
    }
    let answer: serde_json::Value = serde_json::from_str(&first).expect("json");
    assert_eq!(answer["id"], 1);
    assert_eq!(
        answer["result"]["protocolVersion"], "2025-11-25",
        "{answer}"
    );
}

/// Sends one raw HTTP/1.1 request and returns the status code.
async fn raw_status(url: &str, host: &str, body: &str) -> u16 {
    raw_status_with(url, host, "", body).await
}

/// [`raw_status`] with extra header lines (each ending in `\r\n`).
async fn raw_status_with(url: &str, host: &str, extra_headers: &str, body: &str) -> u16 {
    let address = url["http://".len()..]
        .split('/')
        .next()
        .expect("authority")
        .to_owned();
    let path = format!(
        "/{}",
        url["http://".len()..]
            .split_once('/')
            .map_or("", |(_, p)| p)
    );
    let mut stream = tokio::net::TcpStream::connect(&address)
        .await
        .expect("connect");
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\n{extra_headers}Content-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.expect("send");
    let mut response = String::new();
    tokio::time::timeout(LIMIT, stream.read_to_string(&mut response))
        .await
        .expect("an answer in time")
        .expect("read");
    response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("not an HTTP response: {response:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_001_http_refuses_requests_for_another_host() {
    // DNS rebinding protection (and the conformance suite's
    // `dns-rebinding-protection`): a page on attacker.example that resolves
    // to 127.0.0.1 must not reach the local server.
    let serve = HttpServe::start(CONFIG).await;
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;

    let local = raw_status(&serve.url, &serve.base()["http://".len()..], initialize).await;
    let foreign = raw_status(&serve.url, "attacker.example", initialize).await;

    assert!(
        (200..300).contains(&local),
        "a local request was refused: {local}"
    );
    assert!(
        (400..500).contains(&foreign),
        "a request for attacker.example was served: {foreign}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exp_001_replicas_serve_one_2026_client_interchangeably() {
    let (a, b) = (
        HttpServe::start(CONFIG).await,
        HttpServe::start(CONFIG).await,
    );
    assert_eq!(a.path(), b.path());
    let balancer = RoundRobin::start(vec![a.base(), b.base()])
        .await
        .expect("balancer");

    let client = connect(&balancer.url_for(&a.path()), Revision::V2026_07_28).await;
    for _ in 0..6 {
        tokio::time::timeout(LIMIT, client.list_all_tools())
            .await
            .expect("in time")
            .expect("tools/list through either replica");
    }

    let counts = balancer.counts();
    assert!(
        counts.iter().all(|&n| n >= 3),
        "both replicas served requests: {counts:?}"
    );
    assert_eq!(negotiated(&client), "2026-07-28");
}

/// #19 (architect): `--http` binds loopback addresses only until client
/// authentication exists; anything else is a usage error naming the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_001_http_binds_only_to_loopback() {
    for address in ["0.0.0.0:0", "[::]:0", "192.0.2.10:0"] {
        let dir = config_dir(CONFIG);
        let child = serve_command(dir.path(), &["--http", address])
            .spawn()
            .expect("start callgate serve");
        let output = tokio::time::timeout(LIMIT, child.wait_with_output())
            .await
            .expect("a usage error ends the process")
            .expect("wait");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{address}: {stderr}");
        assert!(
            stderr.contains("loopback"),
            "{address}: the reason is not given: {stderr}"
        );
        assert!(
            output.stdout.is_empty(),
            "{address}: it announced an address"
        );
    }
}

/// #19 (architect's decision for #123): a browser page reaches the server
/// only from serve's own loopback origin, on the port it bound: that is
/// `http://127.0.0.1:<port>`, `http://localhost:<port>` or
/// `http://[::1]:<port>`. Every other `Origin` is refused with 403, so a
/// DNS-rebinding page or another site cannot call the local server. A
/// request without `Origin` (not a browser) is served, and the Host check
/// stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_001_http_accepts_only_its_own_loopback_origins() {
    let serve = HttpServe::start(CONFIG).await;
    let host = serve.base()["http://".len()..].to_owned();
    let port: u16 = host
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .unwrap_or_else(|| panic!("no port in {host}"));
    let other_port = if port == u16::MAX { port - 1 } else { port + 1 };
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;

    let mut wrong = Vec::new();
    let plain = raw_status(&serve.url, &host, initialize).await;
    if !(200..300).contains(&plain) {
        wrong.push(format!("no Origin: {plain}, not served"));
    }
    for origin in [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
        format!("http://[::1]:{port}"),
    ] {
        let status = raw_status_with(
            &serve.url,
            &host,
            &format!("Origin: {origin}\r\n"),
            initialize,
        )
        .await;
        if !(200..300).contains(&status) {
            wrong.push(format!("{origin}: {status}, not served"));
        }
    }
    for origin in [
        // The decision's look-alikes.
        format!("http://127.0.0.1.evil.example:{port}"),
        format!("http://127.0.0.1:{other_port}"),
        format!("https://127.0.0.1:{port}"),
        // Another site, another local port, no port, and no origin at all.
        "https://attacker.example".to_owned(),
        "http://localhost:3000".to_owned(),
        "http://127.0.0.1".to_owned(),
        format!("http://localhost.evil.example:{port}"),
        format!("http://evil.example:{port}"),
        "null".to_owned(),
    ] {
        let status = raw_status_with(
            &serve.url,
            &host,
            &format!("Origin: {origin}\r\n"),
            initialize,
        )
        .await;
        if status != 403 {
            wrong.push(format!("{origin}: {status}, not 403"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
