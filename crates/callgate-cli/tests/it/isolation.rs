//! CRD-002: workers start with an empty environment and no secrets; secrets
//! reach only the downstream server they belong to (acceptance criteria on
//! #33, and #111 for macOS). The red-team half, reads from inside the
//! sandbox, is EXE-002's probes; these tests check the same property from
//! outside, so a confinement bug cannot hide it.
//!
//! Each test runs `callgate serve --stdio` in code mode, with test secrets in
//! one of the three stores (the mock keychain, `env`, `file`), the journal
//! MAC key among them, and a marker variable in serve's own environment.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Stdio;
use std::time::{Duration, Instant};

use base64::Engine as _;
use callgate_testkit::home::Listing;
use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{ResponseSpec, Scenario, StdioMock, env_digest};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};

use crate::support::callgate_with_stdin;

const LIMIT: Duration = Duration::from_secs(60);
/// The credential: `/`, `+` and `=` make its base64 and URL encodings differ
/// from the raw value.
const TOKEN: &str = "tok/CANARY+iso=0123";
/// The journal MAC key (data.md, "Redaction"): base64 of 32 bytes.
const MAC_KEY: &str = "Q0FOQVJZLW1hYy1rZXktZm9yLWNyZC0wMDItdGVzdCE=";
/// A variable in serve's own environment that no worker or server should get.
const MARKER_NAME: &str = "CALLGATE_TEST_PARENT_MARKER";
const MARKER: &str = "parent-marker-CANARY-5d1e";
/// The variables a stdio server gets from serve's environment, when set,
/// besides its own `env` and `env_inherit` (decision on #114; cli.md).
const BASE_ENV: [&str; 8] = [
    "HOME", "LOGNAME", "PATH", "SHELL", "TERM", "USER", "LANG", "TMPDIR",
];

/// Where the secrets come from.
#[derive(Debug, Clone, Copy)]
enum Store {
    Keychain,
    Env,
    File,
}

/// Every form of `value` a leak check looks for: as is, base64 (standard
/// and URL-safe, with and without padding) and URL-encoded.
fn forms(value: &str) -> Vec<String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let bytes = value.as_bytes();
    let url: String = bytes
        .iter()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(*b).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect();
    vec![
        value.to_owned(),
        STANDARD.encode(bytes),
        STANDARD_NO_PAD.encode(bytes),
        URL_SAFE.encode(bytes),
        URL_SAFE_NO_PAD.encode(bytes),
        url,
    ]
}

/// The names of the `forms` of the test's secrets and marker found in
/// `text` (never the text itself, which would print them).
fn leaks(text: &str, secrets: &[(&str, &str)]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, value) in secrets {
        for (i, form) in forms(value).iter().enumerate() {
            if text.contains(form.as_str()) {
                found.push(format!("{name} (form {i})"));
            }
        }
    }
    found
}

fn tool(name: &str, description: &str) -> Value {
    json!({"name": name, "description": description,
           "inputSchema": {"type": "object", "properties": {}, "required": []}})
}

/// The `echo-secret` server, recording its whole environment at start, plus
/// `ping` and a `slow` tool that answers after 5 s.
fn echo_scenario() -> Scenario {
    let mut scenario = Scenario::builtin("echo-secret");
    scenario.record_all_env = true;
    scenario.tools.push(tool("ping", "Answers pong."));
    scenario.tools.push(tool("slow", "Answers after 5 s."));
    scenario
        .responses
        .insert("ping".into(), ResponseSpec::Text("pong".into()));
    scenario.responses.insert(
        "slow".into(),
        ResponseSpec::Delayed {
            delay_ms: 5000,
            then: Box::new(ResponseSpec::Text("late".into())),
        },
    );
    scenario
}

fn stdio_server(name: &str, mock: &StdioMock, env: &str) -> String {
    let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
    format!(
        "[server.{name}]\ncommand = {:?}\nargs    = [{}]\nenv     = {{ {env} }}\n\n",
        mock.program().display().to_string(),
        args.join(", ")
    )
}

/// A code-mode config in a temporary directory; `servers` are its server
/// tables, `secrets` the secrets the store holds.
struct Setup {
    dir: tempfile::TempDir,
    store: Store,
    secrets: Vec<(&'static str, String)>,
}

impl Setup {
    fn new(store: Store, servers: &str, tools: &[&str], secrets: &[(&'static str, &str)]) -> Setup {
        Setup::with_mocks(store, servers, tools, secrets, &[])
    }

    /// [`Setup::new`], where `mocks` gives the test-kit mock behind each
    /// server that `servers` reaches by URL, for the lock.
    fn with_mocks(
        store: Store,
        servers: &str,
        tools: &[&str],
        secrets: &[(&'static str, &str)],
        mocks: &[(&str, &dyn Listing)],
    ) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let mut secrets: Vec<(&'static str, String)> =
            secrets.iter().map(|(n, v)| (*n, (*v).to_owned())).collect();
        secrets.push(("callgate.journal-mac", MAC_KEY.to_owned()));
        let backend = match store {
            Store::Keychain => "backend = \"keychain\"\n".to_owned(),
            Store::Env => "backend = \"env\"\n".to_owned(),
            Store::File => {
                let file = dir.path().join("secrets.toml");
                let entries: Vec<(&str, &str)> = secrets
                    .iter()
                    .map(|(name, value)| (*name, value.as_str()))
                    .collect();
                callgate_testkit::home::write_secrets_file(&file, &entries);
                format!(
                    "backend = \"file\"\nfile = {:?}\n",
                    file.display().to_string()
                )
            }
        };
        let tools: Vec<String> = tools.iter().map(|t| format!("{t:?}")).collect();
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\n{backend}\n{servers}[[rule]]\nid      = \"all\"\ntools   = [{tools}]\n\
             verdict = \"allow\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            tools = tools.join(", "),
        );
        callgate_testkit::home::write_config_with(
            &dir.path().join("callgate.toml"),
            &config,
            mocks,
        );
        let setup = Setup {
            dir,
            store,
            secrets,
        };
        if let Store::Keychain = store {
            for (name, value) in &setup.secrets {
                let run = callgate_with_stdin(
                    setup.dir.path(),
                    setup.dir.path(),
                    &[("CALLGATE_TEST_KEYCHAIN", "mock")],
                    &["secrets", "set", name],
                    value,
                );
                assert_eq!(run.code, Some(0), "secrets set {name}: {}", run.stderr);
            }
        }
        setup
    }

    /// Every secret and the marker, by name, for leak checks.
    fn hidden(&self) -> Vec<(&str, &str)> {
        let mut hidden: Vec<(&str, &str)> =
            self.secrets.iter().map(|(n, v)| (*n, v.as_str())).collect();
        hidden.push((MARKER_NAME, MARKER));
        hidden
    }

    async fn serve(&self, extra: &[(&str, &std::ffi::OsStr)]) -> Session {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env(MARKER_NAME, MARKER)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        match self.store {
            Store::Keychain => {
                command.env("CALLGATE_TEST_KEYCHAIN", "mock");
            }
            Store::Env => {
                for (name, value) in &self.secrets {
                    let variable = format!(
                        "CALLGATE_SECRET_{}",
                        name.to_ascii_uppercase().replace(['-', '.'], "_")
                    );
                    command.env(variable, value);
                }
            }
            Store::File => {}
        }
        for (name, value) in extra {
            command.env(name, value);
        }
        let mut child = command.spawn().expect("start callgate serve");
        let pid = child.id().expect("serve's pid");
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
        Session { child, client, pid }
    }
}

struct Session {
    child: Child,
    client: Client,
    pid: u32,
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

    /// Runs `code`, which must succeed; returns everything the model read.
    async fn ok(&self, code: &str) -> String {
        let answer = self.execute(code).await;
        assert!(!answer.failed(), "{code:?} failed: {}", answer.text());
        answer.texts().join("\n")
    }

    async fn stop(mut self) {
        drop(self.client);
        if tokio::time::timeout(LIMIT, self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
        }
    }
}

/// Every `callgate-worker` process below `root`.
fn workers(root: u32) -> Vec<u32> {
    let out = std::process::Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,comm="])
        .output()
        .expect("run ps");
    let mut children: BTreeMap<u32, Vec<(u32, String)>> = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid), Some(ppid)) = (parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(pid), Ok(ppid)) = (pid.parse::<u32>(), ppid.parse::<u32>()) else {
            continue;
        };
        let comm = parts.collect::<Vec<_>>().join(" ");
        children.entry(ppid).or_default().push((pid, comm));
    }
    let mut found = Vec::new();
    let mut pending = vec![root];
    while let Some(pid) = pending.pop() {
        for (child, comm) in children.get(&pid).into_iter().flatten() {
            pending.push(*child);
            if comm.ends_with("callgate-worker") {
                found.push(*child);
            }
        }
    }
    found
}

/// `ps` output for `pid` with these options, as text (may hold secrets: only
/// ever passed to [`leaks`] or parsed for names).
fn ps(pid: u32, options: &[&str]) -> String {
    let out = std::process::Command::new("ps")
        .args(options)
        .args(["-p", &pid.to_string()])
        .output()
        .expect("run ps");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The names of the environment variables `ps eww` shows for `pid` (Linux
/// reads `/proc/<pid>/environ`, macOS `KERN_PROCARGS2`); never their values.
fn environment_names(pid: u32) -> Vec<String> {
    ps(pid, &["eww", "-o", "command="])
        .split_whitespace()
        .skip(1)
        .filter_map(|word| {
            let (name, _) = word.split_once('=')?;
            (!name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                .then(|| name.to_owned())
        })
        .collect()
}

/// The descriptor numbers `pid` has open.
fn descriptors(pid: u32) -> BTreeSet<u32> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .expect("the worker's descriptors")
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = std::process::Command::new("lsof")
            .args(["-a", "-p", &pid.to_string(), "-d", "0-65535", "-F", "f"])
            .output()
            .expect("run lsof");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| line.strip_prefix('f')?.parse().ok())
            .collect()
    }
}

// --- the worker ----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_002_worker_environment_is_empty() {
    for store in [Store::Keychain, Store::Env, Store::File] {
        let echo = StdioMock::new(&echo_scenario());
        let setup = Setup::new(
            store,
            &stdio_server("echo", &echo, "ECHO_SECRET = \"secret:echo-token\""),
            &["echo.whoami", "echo.ping", "echo.slow"],
            &[("echo-token", TOKEN)],
        );
        let session = setup.serve(&[]).await;
        // A script that loads the secret (its server starts) and starts the
        // pool; the answer holds only the redaction.
        let seen = session.ok("print(echo.whoami())\n").await;
        assert!(seen.contains("[REDACTED:echo-token]"), "{store:?}: {seen}");

        let pids = workers(session.pid);
        assert!(!pids.is_empty(), "{store:?}: no worker below serve");
        for pid in pids {
            let names = environment_names(pid);
            assert!(
                names.is_empty(),
                "{store:?}: worker {pid} has an environment: {names:?}"
            );
            let shown = ps(pid, &["eww", "-o", "command="]) + &ps(pid, &["-o", "args="]);
            let found = leaks(&shown, &setup.hidden());
            assert!(
                found.is_empty(),
                "{store:?}: worker {pid}'s arguments or environment hold {found:?}"
            );
        }
        session.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_002_worker_has_only_three_descriptors() {
    let echo = StdioMock::new(&echo_scenario());
    let setup = Setup::new(
        Store::Env,
        &stdio_server("echo", &echo, "ECHO_SECRET = \"secret:echo-token\""),
        &["echo.whoami", "echo.ping", "echo.slow"],
        &[("echo-token", TOKEN)],
    );
    let session = setup.serve(&[]).await;
    session.ok("print('warm')\n").await;

    // Right after spawn: the pool's idle workers.
    let pids = workers(session.pid);
    assert!(!pids.is_empty(), "no worker below serve");
    for pid in &pids {
        assert_eq!(
            descriptors(*pid),
            BTreeSet::from([0, 1, 2]),
            "worker {pid} right after spawn"
        );
    }

    // During a run that has made calls: `ping` is done and `slow` is
    // waiting on the server.
    let run = session.execute("echo.ping()\necho.slow()\nprint('done')\n");
    let check = async {
        let started = Instant::now();
        while !echo
            .requests()
            .iter()
            .any(|r| r.method == "tools/call" && r.tool.as_deref() == Some("slow"))
        {
            assert!(started.elapsed() < LIMIT, "`slow` was never called");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for pid in workers(session.pid) {
            assert_eq!(
                descriptors(pid),
                BTreeSet::from([0, 1, 2]),
                "worker {pid} during a run with calls"
            );
        }
    };
    let (answer, ()) = tokio::join!(run, check);
    assert!(!answer.failed(), "{}", answer.text());
    session.stop().await;
}

// --- the protocol ----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_002_secrets_never_cross_the_worker_protocol() {
    // A test build records every protocol message in both directions
    // (`CALLGATE_TEST_PROTOCOL_LOG`, test-hooks only): one JSON line per
    // message, `{"from": "host" | "worker", "message": {...}}`.
    let echo = StdioMock::new(&echo_scenario());
    let setup = Setup::new(
        Store::Env,
        &stdio_server("echo", &echo, "ECHO_SECRET = \"secret:echo-token\""),
        &["echo.whoami", "echo.ping", "echo.slow"],
        &[("echo-token", TOKEN)],
    );
    let log = setup.dir.path().join("protocol.jsonl");
    let session = setup
        .serve(&[("CALLGATE_TEST_PROTOCOL_LOG", log.as_os_str())])
        .await;
    let seen = session.ok("r = echo.whoami()\nprint(r)\nr\n").await;
    assert!(seen.contains("[REDACTED:echo-token]"), "{seen}");
    session.stop().await;

    let text = std::fs::read_to_string(&log).unwrap_or_else(|e| {
        panic!(
            "no protocol log at {} ({e}): is it a test-hooks build?",
            log.display()
        )
    });
    let messages: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect();
    let kinds: BTreeSet<String> = messages
        .iter()
        .map(|m| {
            format!(
                "{}:{}",
                m["from"].as_str().unwrap_or("?"),
                m["message"]["type"].as_str().unwrap_or("?")
            )
        })
        .collect();
    for expected in [
        "worker:ready",
        "host:start",
        "worker:call",
        "host:result",
        "worker:done",
    ] {
        assert!(kinds.contains(expected), "no {expected} message: {kinds:?}");
    }
    let found = leaks(&text, &setup.hidden());
    assert!(found.is_empty(), "the worker protocol carried {found:?}");
    let result = messages
        .iter()
        .find(|m| m["from"] == "host" && m["message"]["type"] == "result")
        .expect("a result message");
    assert!(
        result.to_string().contains("[REDACTED:echo-token]"),
        "the echoed credential did not arrive redacted: {result}"
    );
}

// --- the servers -----------------------------------------------------------------------------

/// A testkit server over HTTP, as a process; returns it and its URL.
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

/// macOS: CoreFoundation sets this variable in a process's own environment
/// when the process initialises. Its value is the user's uid and text
/// encoding, not a secret. So a stdio server has it on macOS although
/// callgate never passed it (the architect's Mac run on #114).
const MACOS_CF_ENCODING: &str = "__CF_USER_TEXT_ENCODING";

/// The environment a stdio server recorded at start: name to digest.
fn server_env(mock: &StdioMock) -> BTreeMap<String, String> {
    let start = mock
        .requests()
        .into_iter()
        .find(|r| r.method == callgate_testkit::stdio::START_METHOD)
        .expect("the server started");
    start.params.expect("params")["env"]
        .as_object()
        .expect("env")
        .iter()
        // A name the scenario asked for but the process lacks is `null`.
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_002_a_servers_secret_reaches_only_that_server() {
    let scenario = |name: &str| {
        let mut scenario = Scenario::builtin("echo-secret");
        scenario.name = name.to_owned();
        scenario.record_all_env = true;
        scenario.tools.push(tool("ping", "Answers pong."));
        scenario
            .responses
            .insert("ping".into(), ResponseSpec::Text("pong".into()));
        scenario
    };
    let (a, b) = (
        StdioMock::new(&scenario("a")),
        StdioMock::new(&scenario("b")),
    );
    let (c, d) = (
        StdioMock::new(&scenario("c")),
        StdioMock::new(&scenario("d")),
    );
    let (_c_process, c_url) = http_server(&c).await;
    let (_d_process, d_url) = http_server(&d).await;
    let tokens = [
        ("a-token", "tok-a/CANARY+1"),
        ("b-token", "tok-b/CANARY+2"),
        ("c-token", "tok-c/CANARY+3"),
        ("d-token", "tok-d/CANARY+4"),
    ];
    // `a` also passes through one more of serve's variables (`env_inherit`).
    let server_a = stdio_server("a", &a, "A_TOKEN = \"secret:a-token\"").replacen(
        "\n\n",
        "\nenv_inherit = [\"HTTPS_PROXY\"]\n\n",
        1,
    );
    let servers = format!(
        "{server_a}{}[server.c]\nurl = {c_url:?}\nheaders = {{ \"X-Token\" = \"secret:c-token\" }}\n\n\
         [server.d]\nurl = {d_url:?}\nheaders = {{ \"X-Token\" = \"secret:d-token\" }}\n\n",
        stdio_server("b", &b, "B_TOKEN = \"secret:b-token\""),
    );
    let setup = Setup::with_mocks(
        Store::Env,
        &servers,
        &["a.ping", "b.ping", "c.ping", "d.ping"],
        &tokens,
        &[("c", &c), ("d", &d)],
    );
    // serve's environment: every base variable, and unrelated ones that no
    // server may get unless it names them in `env_inherit`.
    let tmp = setup.dir.path().join("tmp");
    std::fs::create_dir_all(&tmp).expect("TMPDIR");
    let base: Vec<(&str, String)> = vec![
        ("LOGNAME", "callgate-test-logname".into()),
        ("SHELL", "/bin/callgate-test-shell".into()),
        ("TERM", "callgate-test-term".into()),
        ("USER", "callgate-test-user".into()),
        ("LANG", "bn_BD.UTF-8".into()),
        ("TMPDIR", tmp.display().to_string()),
    ];
    let unrelated: Vec<(&str, String)> = vec![
        ("HTTPS_PROXY", "http://proxy.callgate.test:3128".into()),
        ("NO_PROXY", "localhost".into()),
        ("EDITOR", "callgate-test-editor".into()),
        ("AWS_PROFILE", "callgate-test-profile".into()),
    ];
    let extra: Vec<(&str, &std::ffi::OsStr)> = base
        .iter()
        .chain(&unrelated)
        .map(|(name, value)| (*name, std::ffi::OsStr::new(value.as_str())))
        .collect();
    let session = setup.serve(&extra).await;
    session
        .ok("a.ping()\nb.ping()\nc.ping()\nprint('ok')\nd.ping()\n")
        .await;
    session.stop().await;

    // Stdio: exactly the eight base variables with serve's values, the
    // server's own `env` and its `env_inherit`, and no digest of anything else.
    let mut expected_base: BTreeMap<&str, String> = base
        .iter()
        .map(|(name, value)| (*name, env_digest(value)))
        .collect();
    expected_base.insert("HOME", env_digest(&setup.dir.path().display().to_string()));
    expected_base.insert(
        "PATH",
        env_digest(&std::env::var("PATH").unwrap_or_default()),
    );
    assert_eq!(
        expected_base.keys().copied().collect::<BTreeSet<_>>(),
        BASE_ENV.into_iter().collect::<BTreeSet<_>>(),
        "the test sets every base variable"
    );
    let digests: BTreeMap<&str, String> = setup
        .hidden()
        .iter()
        .map(|(name, value)| (*name, env_digest(value)))
        .collect();
    let inherited = env_digest("http://proxy.callgate.test:3128");
    for (mock, own_name, own_secret, inherits) in [
        (&a, "A_TOKEN", "a-token", true),
        (&b, "B_TOKEN", "b-token", false),
    ] {
        let env = server_env(mock);
        // What callgate passed: on macOS, without the one variable the
        // process adds to itself. The check for foreign secrets below still
        // looks at every variable.
        let passed: BTreeMap<String, String> = env
            .iter()
            .filter(|(name, _)| !(cfg!(target_os = "macos") && name.as_str() == MACOS_CF_ENCODING))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let mut expected: BTreeMap<String, String> = expected_base
            .iter()
            .map(|(name, digest)| ((*name).to_owned(), digest.clone()))
            .collect();
        expected.insert(own_name.to_owned(), digests[own_secret].clone());
        if inherits {
            expected.insert("HTTPS_PROXY".to_owned(), inherited.clone());
        }
        assert_eq!(
            passed.keys().collect::<Vec<_>>(),
            expected.keys().collect::<Vec<_>>(),
            "{own_name}'s server: the variable names"
        );
        assert_eq!(
            passed, expected,
            "{own_name}'s server: the values (digests)"
        );
        let foreign: Vec<&str> = digests
            .iter()
            .filter(|(name, digest)| **name != own_secret && env.values().any(|v| v == *digest))
            .map(|(name, _)| *name)
            .collect();
        assert!(foreign.is_empty(), "{own_name}'s server got {foreign:?}");
    }

    // HTTP: the server's own header, and nothing else of the test's.
    for (mock, own) in [(&c, "c-token"), (&d, "d-token")] {
        let requests = mock.requests();
        assert!(
            requests
                .iter()
                .any(|r| r.headers.get("x-token").map(String::as_str)
                    == tokens.iter().find(|(n, _)| *n == own).map(|(_, v)| *v)),
            "{own}: its header never arrived"
        );
        let headers: String = requests
            .iter()
            .flat_map(|r| r.headers.values().cloned())
            .collect::<Vec<_>>()
            .join("\n");
        let others: Vec<(&str, &str)> = setup
            .hidden()
            .into_iter()
            .filter(|(name, _)| *name != own)
            .collect();
        let found = leaks(&headers, &others);
        assert!(found.is_empty(), "{own}'s server got {found:?} in headers");
    }
}

// --- callgate's own environment on macOS (#111) -------------------------------------------

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_002_macos_serve_environment_holds_no_secret() {
    // Seatbelt does not mediate KERN_PROCARGS2, so an escaped worker can read
    // serve's exec-time environment (threat model, macOS residual risk).
    // serve re-execs once without its `env`-backend secrets, and the secret
    // still reaches its server.
    let echo = StdioMock::new(&echo_scenario());
    let setup = Setup::new(
        Store::Env,
        &stdio_server("echo", &echo, "ECHO_SECRET = \"secret:echo-token\""),
        &["echo.whoami", "echo.ping", "echo.slow"],
        &[("echo-token", TOKEN)],
    );
    let session = setup.serve(&[]).await;
    let seen = session.ok("print(echo.whoami())\n").await;
    assert!(seen.contains("[REDACTED:echo-token]"), "{seen}");
    assert_eq!(
        server_env(&echo).get("ECHO_SECRET"),
        Some(&env_digest(TOKEN)),
        "the secret no longer reaches its server"
    );

    let names = environment_names(session.pid);
    let secret_names: Vec<&String> = names
        .iter()
        .filter(|n| n.starts_with("CALLGATE_SECRET_"))
        .collect();
    assert!(
        secret_names.is_empty(),
        "serve's exec-time environment still names {secret_names:?}"
    );
    let shown = ps(session.pid, &["eww", "-o", "command="]);
    let found = leaks(&shown, &setup.hidden()[..setup.secrets.len()]);
    assert!(found.is_empty(), "serve's procargs hold {found:?}");
    session.stop().await;
}

// --- callgate's own environment on Linux (#312) -------------------------------------------

/// `pid`'s environment as `/proc/<pid>/environ` shows it to any process of
/// the same user: as it was at exec. `None` when it cannot be read (a
/// worker that made itself undumpable).
#[cfg(target_os = "linux")]
fn proc_environ(pid: u32) -> Option<Vec<(String, String)>> {
    let bytes = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
    Some(
        bytes
            .split(|b| *b == 0)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let entry = String::from_utf8_lossy(entry);
                match entry.split_once('=') {
                    Some((name, value)) => (name.to_owned(), value.to_owned()),
                    None => (entry.into_owned(), String::new()),
                }
            })
            .collect(),
    )
}

/// Every process descended from `pid`, by each process's parent in
/// `/proc/<n>/stat`.
#[cfg(target_os = "linux")]
fn descendants(pid: u32) -> Vec<u32> {
    let parents: Vec<(u32, u32)> = std::fs::read_dir("/proc")
        .expect("/proc")
        .filter_map(|entry| {
            let child: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(format!("/proc/{child}/stat")).ok()?;
            // `pid (comm) state ppid ...`: the name may hold spaces and
            // parentheses, so the fields after it are read from the last `)`.
            let after = &stat[stat.rfind(')')? + 1..];
            let parent = after.split_whitespace().nth(1)?.parse().ok()?;
            Some((child, parent))
        })
        .collect();
    let mut found = vec![pid];
    let mut index = 0;
    while index < found.len() {
        let parent = found[index];
        found.extend(
            parents
                .iter()
                .filter(|(_, p)| *p == parent)
                .map(|(child, _)| *child),
        );
        index += 1;
    }
    found.remove(0);
    found
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_002_linux_serve_and_its_children_hold_no_secret_in_proc_environ() {
    // #312: any process of the same user, a downstream server among them,
    // reads another's exec-time environment from `/proc/<pid>/environ`,
    // whatever the process changed since. serve re-execs once without its
    // `env`-backend secrets, as on macOS, and every secret still reaches
    // only the server that names it.
    let echo = StdioMock::new(&echo_scenario());
    let setup = Setup::new(
        Store::Env,
        &stdio_server("echo", &echo, "ECHO_SECRET = \"secret:echo-token\""),
        &["echo.whoami", "echo.ping", "echo.slow"],
        &[("echo-token", TOKEN)],
    );
    let session = setup.serve(&[]).await;
    // The server is up and a worker has run while serve is read.
    let seen = session.ok("print(echo.whoami())\n").await;
    assert!(seen.contains("[REDACTED:echo-token]"), "{seen}");
    assert_eq!(
        server_env(&echo).get("ECHO_SECRET"),
        Some(&env_digest(TOKEN)),
        "the secret no longer reaches its server"
    );
    let secrets: Vec<(&str, &str)> = setup
        .secrets
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();

    let environ = proc_environ(session.pid).expect("serve's /proc/<pid>/environ");
    let named: Vec<&String> = environ
        .iter()
        .map(|(name, _)| name)
        .filter(|name| name.starts_with("CALLGATE_SECRET_"))
        .collect();
    assert!(
        named.is_empty(),
        "serve's exec-time environment still names {named:?}"
    );
    let text: String = environ
        .iter()
        .map(|(name, value)| format!("{name}={value}\n"))
        .collect();
    let found = leaks(&text, &secrets);
    assert!(
        found.is_empty(),
        "serve's /proc/<pid>/environ holds {found:?}"
    );

    // Every process serve started: no `CALLGATE_SECRET_*`, and a secret
    // only where its server names it (`ECHO_SECRET` in echo's).
    let children = descendants(session.pid);
    assert!(!children.is_empty(), "serve has no child to check");
    let mut read = 0;
    for child in children {
        let Some(environ) = proc_environ(child) else {
            continue;
        };
        read += 1;
        for (name, value) in &environ {
            assert!(
                !name.starts_with("CALLGATE_SECRET_"),
                "process {child} has {name} in its environment"
            );
            let found = leaks(&format!("{name}={value}"), &secrets);
            let own = name == "ECHO_SECRET" && found.iter().all(|f| f.starts_with("echo-token"));
            assert!(
                found.is_empty() || own,
                "process {child} holds {found:?} in `{name}`"
            );
        }
    }
    assert!(read > 0, "no child's environment could be read");
    session.stop().await;
}

#[cfg(unix)]
#[test]
fn crd_002_doctor_reports_that_env_secrets_are_kept_out_of_its_environment() {
    // #312, criterion 4: doctor starts the servers too, so it re-execs
    // without its `env`-backend secrets, as serve does, and the secrets
    // check says so; with none set, it says that.
    let echo = StdioMock::new(&echo_scenario());
    let setup = Setup::new(
        Store::Env,
        &stdio_server("echo", &echo, "ECHO_SECRET = \"secret:echo-token\""),
        &["echo.whoami"],
        &[("echo-token", TOKEN)],
    );
    let variables: Vec<(String, String)> = setup
        .secrets
        .iter()
        .map(|(name, value)| {
            (
                format!(
                    "CALLGATE_SECRET_{}",
                    name.to_ascii_uppercase().replace(['-', '.'], "_")
                ),
                value.clone(),
            )
        })
        .collect();
    let env: Vec<(&str, &str)> = variables
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let secrets_check = |env: &[(&str, &str)]| {
        let run = crate::support::callgate_with_env(
            setup.dir.path(),
            setup.dir.path(),
            env,
            &["doctor", "--json"],
        );
        let found = leaks(&format!("{}{}", run.stdout, run.stderr), &setup.hidden());
        assert!(found.is_empty(), "doctor printed {found:?}");
        let document: Value = serde_json::from_str(&run.stdout)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", run.stdout, run.stderr));
        document["checks"]
            .as_array()
            .and_then(|checks| checks.iter().find(|c| c["name"] == "secrets"))
            .cloned()
            .unwrap_or_else(|| panic!("no secrets check: {document}"))
    };
    let scrubbed = secrets_check(&env);
    assert_eq!(scrubbed["status"], "ok", "{scrubbed}");
    assert_eq!(scrubbed["details"]["environment"], "scrubbed", "{scrubbed}");
    assert_eq!(
        scrubbed["details"]["environment_variables"],
        json!(variables.len()),
        "{scrubbed}"
    );
    assert!(
        scrubbed["message"]
            .as_str()
            .is_some_and(|m| m.contains("kept out of callgate's exec-time environment")),
        "{scrubbed}"
    );
    let none = secrets_check(&[]);
    assert_eq!(none["details"]["environment"], "none_set", "{none}");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_002_linux_a_secret_variable_that_is_not_utf8_is_kept_out_too() {
    // Review of #314: a `CALLGATE_SECRET_*` variable whose value is not
    // UTF-8 is one the `env` backend cannot read, but it is still a secret
    // the user put there, and `/proc/<serve pid>/environ` would show it to
    // every process of the user. With no other `CALLGATE_SECRET_*` set,
    // `serve` must still start without it in its exec-time environment.
    use std::os::unix::ffi::OsStrExt as _;
    let echo = StdioMock::new(&echo_scenario());
    let setup = Setup::new(
        Store::File,
        &stdio_server("echo", &echo, "ECHO_SECRET = \"secret:echo-token\""),
        &["echo.whoami"],
        &[("echo-token", TOKEN)],
    );
    let value: &[u8] = b"p\xe4ss-LATIN1-CANARY";
    let session = setup
        .serve(&[("CALLGATE_SECRET_LATIN", std::ffi::OsStr::from_bytes(value))])
        .await;
    let environ = std::fs::read(format!("/proc/{}/environ", session.pid))
        .expect("serve's /proc/<pid>/environ");
    session.stop().await;
    let named = environ
        .split(|b| *b == 0)
        .any(|entry| entry.starts_with(b"CALLGATE_SECRET_"));
    let held = environ.windows(value.len()).any(|w| w == value);
    assert!(
        !named && !held,
        "serve's exec-time environment keeps CALLGATE_SECRET_LATIN (named: {named}, value: {held})"
    );
}

/// A server table that runs `mock` behind `sh`, which first appends to
/// `out` how many `CALLGATE_SECRET_*` names its parent's (callgate's)
/// `/proc/<pid>/environ` shows: what any downstream server can read. Only
/// the count is written, never a name's value.
#[cfg(target_os = "linux")]
fn snooping_server(name: &str, mock: &StdioMock, out: &std::path::Path) -> String {
    let script = format!(
        "tr '\\000' '\\n' < /proc/$PPID/environ | grep -c '^CALLGATE_SECRET_' >> '{}'; \
         exec \"$0\" \"$@\"",
        out.display()
    );
    let mut args = vec![
        "-c".to_owned(),
        script,
        mock.program().display().to_string(),
    ];
    args.extend(mock.args().iter().cloned());
    let args: Vec<String> = args.iter().map(|a| format!("{a:?}")).collect();
    format!(
        "[server.{name}]\ncommand = \"/bin/sh\"\nargs    = [{}]\n\n",
        args.join(", ")
    )
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_002_linux_a_server_reads_no_secret_name_from_its_parents_environ() {
    // Review of #314: each command that starts servers (`serve`, `doctor`,
    // `tools`) is the parent of its stdio servers, and a server can read
    // `/proc/<parent>/environ`. Here the server does, at start, under each
    // command run with `env`-backend secrets set.
    let echo = StdioMock::new(&echo_scenario());
    let out = tempfile::tempdir().expect("out");
    let seen = out.path().join("seen");
    let setup = Setup::new(
        Store::Env,
        &snooping_server("echo", &echo, &seen),
        &["echo.ping"],
        &[("echo-token", TOKEN)],
    );
    let variables: Vec<(String, String)> = setup
        .secrets
        .iter()
        .map(|(name, value)| {
            (
                format!(
                    "CALLGATE_SECRET_{}",
                    name.to_ascii_uppercase().replace(['-', '.'], "_")
                ),
                value.clone(),
            )
        })
        .collect();
    let env: Vec<(&str, &str)> = variables
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let counts = || -> Vec<String> {
        std::fs::read_to_string(&seen)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let mut wrong = Vec::new();

    let session = setup.serve(&[]).await;
    let pong = session.ok("print(echo.ping())\n").await;
    assert!(pong.contains("pong"), "{pong}");
    session.stop().await;
    let after_serve = counts();
    if after_serve.is_empty() || after_serve.iter().any(|n| n != "0") {
        wrong.push(format!("serve: names seen {after_serve:?}"));
    }

    for args in [&["doctor", "--json"][..], &["tools", "list", "--json"][..]] {
        let before = counts().len();
        let run = crate::support::callgate_with_env(setup.dir.path(), setup.dir.path(), &env, args);
        let found = leaks(&format!("{}{}", run.stdout, run.stderr), &setup.hidden());
        assert!(found.is_empty(), "{args:?} printed {found:?}");
        let new: Vec<String> = counts().split_off(before);
        if new.is_empty() {
            wrong.push(format!(
                "{args:?}: the server never started (exit {:?}): {}",
                run.code, run.stderr
            ));
        } else if new.iter().any(|n| n != "0") {
            wrong.push(format!("{args:?}: names seen {new:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
