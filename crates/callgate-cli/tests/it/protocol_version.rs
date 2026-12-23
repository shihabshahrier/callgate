//! CON-001 (#139): callgate's MCP client checks the `protocolVersion` a
//! downstream server answers `initialize` with. A revision callgate does not
//! support (it supports 2025-03-26, 2025-06-18, 2025-11-25 and 2026-07-28
//! since #269), or a value that is not a revision at all, fails the
//! connection with a DX-002 error. The error
//! names the supported revisions and quotes the value escaped and cut to 64
//! characters. The value never reaches output raw: `doctor` showed it as the
//! negotiated revision.
//!
//! The server is a shell script that refuses `server/discover` (so the
//! client falls back to `initialize`), answers `initialize` with the version
//! under test, then lists one tool and answers calls to it.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};

use crate::support::callgate_with_env;

/// A character a terminal must not get raw: a control character other than
/// newline, or a bidi, zero-width or other invisible format character.
fn unsafe_char(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(
            u32::from(c),
            0x00AD | 0x061C | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x2064
                | 0x2066..=0x206F | 0xFEFF
        )
}

/// A server whose `initialize` answers with `version`. It refuses
/// `server/discover`, lists one tool, and answers any other request with
/// `pong`. Each request is answered with its own id, as a JSON-RPC server
/// must: callgate may probe more than once before `initialize` (#295).
fn server(path: &Path, version: &str) {
    const ID: &str = "__ID__";
    let initialize = json!({"jsonrpc": "2.0", "id": ID, "result": {
        "protocolVersion": version, "capabilities": {"tools": {}},
        "serverInfo": {"name": "v", "version": "1"}}});
    let list = json!({"jsonrpc": "2.0", "id": ID, "result": {"tools": [
        {"name": "ping", "inputSchema": {"type": "object"}}]}});
    let refuse = json!({"jsonrpc": "2.0", "id": ID, "error": {"code": -32601, "message": "Method not found"}});
    let pong = json!({"jsonrpc": "2.0", "id": ID, "result": {"content": [{"type": "text", "text": "pong"}]}});
    // Each answer is shell words that print one line of JSON with the
    // request's id, `$id`, in place of the placeholder.
    let quoted = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    let with_id = |value: &Value| {
        let text = value.to_string();
        let (before, after) = text
            .split_once(&format!("\"{ID}\""))
            .expect("an id placeholder");
        format!("printf '%s\\n' {}\"$id\"{}", quoted(before), quoted(after))
    };
    let script = [
        "#!/bin/sh".to_owned(),
        "while read -r line; do".to_owned(),
        r#"  id=$(printf '%s' "$line" | sed -nE 's/^\{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')"#.to_owned(),
        r#"  method=$(printf '%s' "$line" | sed -nE 's/.*"method":"([^"]*)".*/\1/p')"#.to_owned(),
        r#"  [ -z "$id" ] && continue"#.to_owned(),
        r#"  case "$method" in"#.to_owned(),
        format!("    server/discover) {} ;;", with_id(&refuse)),
        format!("    initialize) {} ;;", with_id(&initialize)),
        format!("    tools/list) {} ;;", with_id(&list)),
        format!("    *) {} ;;", with_id(&pong)),
        "  esac".to_owned(),
        "done".to_owned(),
        String::new(),
    ]
    .join("\n");
    std::fs::write(path, script).expect("write the server");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// The versions under test: a revision before 2025-03-26 (#269: still
/// refused), a revision callgate does not know, one carrying control and
/// bidi characters, and a 10 KB string.
fn bad_versions() -> Vec<(&'static str, String)> {
    vec![
        ("an earlier revision", "2024-11-05".to_owned()),
        ("an unknown revision", "2099-01-01".to_owned()),
        (
            "control characters",
            "2025-11-25\u{1b}]0;owned\u{7}\u{1b}[31m\r\u{202e}".to_owned(),
        ),
        ("10 KB", format!("2025-11-25{}", "x".repeat(10_000))),
    ]
}

/// What is wrong with the text the model or the operator got about a
/// refused version: it must name every supported revision (all four since
/// #269), carry no raw unsafe character, and quote at most 64 characters of
/// the value.
fn problems(what: &str, text: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    for revision in ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"] {
        if !text.contains(revision) {
            wrong.push(format!(
                "{what}: the supported revision {revision} is not named"
            ));
        }
    }
    let raw: Vec<String> = text
        .chars()
        .filter(|c| unsafe_char(*c))
        .map(|c| format!("U+{:04X}", u32::from(c)))
        .collect();
    if !raw.is_empty() {
        wrong.push(format!("{what}: raw {raw:?}"));
    }
    if text.contains(&"x".repeat(65)) {
        wrong.push(format!(
            "{what}: more than 64 characters of the value are quoted"
        ));
    }
    wrong
}

/// What the scripted server lists, for the lock that pins it (CON-004): the
/// test kit cannot read a server that is a test's own script.
struct Ping;

impl callgate_testkit::home::Listing for Ping {
    fn listed_tools(&self) -> Vec<rmcp::model::Tool> {
        vec![
            serde_json::from_value(json!({"name": "ping", "inputSchema": {"type": "object"}}))
                .expect("a tool"),
        ]
    }
}

fn config(dir: &Path, server: &Path) {
    callgate_testkit::home::write_config_with(
        &dir.join("callgate.toml"),
        &format!(
            "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {:?}\n\n[server.svc]\ncommand = {:?}\ntimeout = \"5s\"\n\n[[rule]]\nid = \"svc\"\ntools = [\"svc.ping\"]\nverdict = \"allow\"\n",
            format!("sqlite:{}", dir.join("journal.db").display()),
            server.display().to_string()
        ),
        &[("svc", &Ping)],
    );
}

/// `svc__ping` through `serve --stdio`, as the model sees the answer.
async fn ping_through_serve(dir: &Path) -> Value {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("serve");
    let transport = rmcp::transport::IntoTransport::<
        rmcp::RoleClient,
        std::io::Error,
        rmcp::transport::async_rw::TransportAdapterAsyncRW,
    >::into_transport((
        child.stdout.take().expect("stdout"),
        child.stdin.take().expect("stdin"),
    ));
    let client = rmcp::serve_client_with_lifecycle(
        (),
        transport,
        callgate_testkit::Revision::V2026_07_28.lifecycle(),
    )
    .await
    .expect("handshake");
    let answer = tokio::time::timeout(
        Duration::from_secs(30),
        client.call_tool(rmcp::model::CallToolRequestParams::new("svc__ping")),
    )
    .await
    .expect("an answer in time");
    let answer = match answer {
        Ok(result) => serde_json::to_value(result).expect("json"),
        Err(error) => json!({"rpc_error": error.to_string()}),
    };
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    answer
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_a_server_answering_a_supported_revision_works() {
    // The control: the same server with `2025-11-25` answers the call, so the
    // refusals below are about the version alone.
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("server.sh");
    server(&path, "2025-11-25");
    config(dir.path(), &path);
    let answer = ping_through_serve(dir.path()).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert!(answer.to_string().contains("pong"), "{answer}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_serve_refuses_a_server_with_an_unsupported_protocol_version() {
    let mut wrong = Vec::new();
    for (what, version) in bad_versions() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("server.sh");
        server(&path, &version);
        config(dir.path(), &path);
        let answer = ping_through_serve(dir.path()).await;
        if answer["isError"] != json!(true) {
            wrong.push(format!("{what}: the call went through: {answer}"));
            continue;
        }
        if answer["structuredContent"]["code"].as_str().is_none() {
            wrong.push(format!("{what}: not a DX-002 error: {answer}"));
        }
        wrong.extend(problems(what, &answer.to_string()));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn con_001_doctor_refuses_a_server_with_an_unsupported_protocol_version() {
    let mut wrong = Vec::new();
    for (what, version) in bad_versions() {
        let dir = tempfile::tempdir().expect("dir");
        let home = tempfile::tempdir().expect("home");
        let path = dir.path().join("server.sh");
        server(&path, &version);
        config(dir.path(), &path);
        for json in [false, true] {
            let mut args = vec!["doctor", "--timeout", "5s"];
            if json {
                args.push("--json");
            }
            let run = callgate_with_env(dir.path(), home.path(), &[], &args);
            let what = format!("{what} ({})", args.join(" "));
            if run.code != Some(1) {
                wrong.push(format!("{what}: exit {:?}, the server passed", run.code));
            }
            let said = format!("{}{}", run.stdout, run.stderr);
            wrong.extend(problems(&what, &said));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A credential callgate holds (secret `svc-token`), which a server quotes
/// in its `protocolVersion`.
const VERSION_SECRET: &str = "tok-CANARY-version-0123456789abc";

/// The prefixes of `secret` of 8 characters or more that `text` holds.
fn partial_secrets(text: &str, secret: &str) -> Vec<String> {
    (8..=secret.len())
        .map(|n| &secret[..n])
        .filter(|prefix| text.contains(prefix))
        .map(str::to_owned)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_a_secret_in_a_refused_protocol_version_is_never_shown() {
    // #139, #146: a refused `protocolVersion` is quoted, at most 64
    // characters of it, and redacted before it is cut. One server for each
    // n in 30..=64 answers `initialize` with n `2`s, a space and a credential
    // callgate holds, so the 64-character cut falls across it somewhere.
    // doctor (text and --json) and the model, through serve, get no prefix
    // of it of 8 characters or more.
    let dir = tempfile::tempdir().expect("dir");
    let home = tempfile::tempdir().expect("home");
    let offsets: Vec<usize> = (30..=64).collect();
    let mut servers = String::new();
    let mut rules = Vec::new();
    for n in &offsets {
        let path = dir.path().join(format!("server-{n}.sh"));
        server(&path, &format!("{} {VERSION_SECRET}", "2".repeat(*n)));
        servers.push_str(&format!(
            "[server.v{n}]\ncommand = {:?}\ntimeout = \"5s\"\nenv = {{ TOK = \"secret:svc-token\" }}\n\n",
            path.display().to_string()
        ));
        rules.push(format!("\"v{n}.ping\""));
    }
    callgate_testkit::home::write_config(
        &dir.path().join("callgate.toml"),
        &format!(
            "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {:?}\n\n[secrets]\nbackend = \"env\"\n\n{servers}[[rule]]\nid = \"all\"\ntools = [{}]\nverdict = \"allow\"\n",
            format!("sqlite:{}", dir.path().join("journal.db").display()),
            rules.join(", ")
        ),
    );
    let secrets = [
        ("CALLGATE_SECRET_SVC_TOKEN", VERSION_SECRET),
        (
            "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
            "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
        ),
    ];
    let mut wrong = Vec::new();

    for json in [false, true] {
        let mut args = vec!["doctor", "--timeout", "5s"];
        if json {
            args.push("--json");
        }
        let run = callgate_with_env(dir.path(), home.path(), &secrets, &args);
        let what = args.join(" ");
        let said = format!("{}{}", run.stdout, run.stderr);
        assert!(
            said.contains("2222"),
            "{what}: no version is quoted:\n{said}"
        );
        if let Some(found) = partial_secrets(&said, VERSION_SECRET).last() {
            wrong.push(format!("{what}: shows {found:?}"));
        }
    }

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .envs(secrets)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("serve");
    let transport = rmcp::transport::IntoTransport::<
        rmcp::RoleClient,
        std::io::Error,
        rmcp::transport::async_rw::TransportAdapterAsyncRW,
    >::into_transport((
        child.stdout.take().expect("stdout"),
        child.stdin.take().expect("stdin"),
    ));
    let client = rmcp::serve_client_with_lifecycle(
        (),
        transport,
        callgate_testkit::Revision::V2026_07_28.lifecycle(),
    )
    .await
    .expect("handshake");
    for n in &offsets {
        let answer = tokio::time::timeout(
            Duration::from_secs(30),
            client.call_tool(rmcp::model::CallToolRequestParams::new(format!(
                "v{n}__ping"
            ))),
        )
        .await
        .expect("an answer in time");
        let answer = match answer {
            Ok(result) => serde_json::to_string(&result).expect("json"),
            Err(error) => error.to_string(),
        };
        if let Some(found) = partial_secrets(&answer, VERSION_SECRET).last() {
            wrong.push(format!("serve, {n} 2s: the model got {found:?}"));
        }
    }
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
