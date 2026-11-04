//! TRU-002, credential leaks (CRD-003; threat model, "Secret exfiltration"):
//! one secret, seeded in the `env` store and in a downstream server's
//! environment, reaches none of the places it could leak through: answers
//! the model gets (results, tool errors, protocol errors, script output),
//! serve's logs (text and JSON, at `debug`, which logs the server's own
//! stderr) and the journal. The redactor covers the value and its common
//! encodings, base64 and URL-encoded (data.md, "Secrets").
//!
//! `runs show` is checked in `jrn_002_no_secret_value_reaches_runs_output`,
//! and the worker's environment in the CRD-002 isolation tests.

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::{Value, json};

use super::common::{Project, call, contains, read, server};

/// Characters that base64 and URL encoding both change.
const TOKEN: &str = "tok/CANARY+leak=93&b";

/// Standard base64, with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Percent-encoding of everything but RFC 3986's unreserved characters.
fn url_encoded(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn scenario() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object"}})
    };
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [tool("plain"), tool("b64"), tool("url"), tool("err"), tool("proto"),
                      tool("noisy")],
            "responses": {
                // The server hands back the credential it was given...
                "plain": {"env": "ECHO_SECRET"},
                // ...encoded...
                "b64": {"text": format!("encoded {}", base64(TOKEN.as_bytes()))},
                "url": {"text": format!("link https://x.example/?t={}", url_encoded(TOKEN))},
                // ...in its errors...
                "err": {"tool_error": format!("authentication failed for {TOKEN}")},
                "proto": {"protocol_error": {"code": -32603, "message": format!("{TOKEN} refused")}},
                // ...and on its stderr, which serve logs at `debug`.
                "noisy": {"stderr": {"lines": [{"env": {"prefix": "token=", "name": "ECHO_SECRET"}}],
                                     "then": {"text": "quiet now"}}}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_credential_a_secret_reaches_no_sink_in_any_encoding() {
    assert_eq!(base64(b"Man"), "TWFu");
    assert_eq!(base64(b"Ma"), "TWE=");
    let forms = [
        TOKEN.to_owned(),
        base64(TOKEN.as_bytes()),
        url_encoded(TOKEN),
    ];
    let project = Project::new();
    let svc = StdioMock::new(&scenario());
    let rest = format!(
        "{}\n[[rule]]\nid      = \"svc\"\ntools   = [\"svc.*\"]\nverdict = \"allow\"\n",
        server("svc", &svc, "env = { ECHO_SECRET = \"secret:svc-token\" }")
    );
    let env = [("CALLGATE_SECRET_SVC_TOKEN", TOKEN)];
    let mut answers: Vec<(String, Value)> = Vec::new();

    // Code mode: each tool through `call_tool`, then all of them from a
    // script that prints what it got, errors included. Logs as text.
    project.config("code", &rest);
    let text_log = project.path().join("serve-text.log");
    let serve = project
        .serve(&["--log-level", "debug"], &env, Some(&text_log))
        .await;
    for tool in ["plain", "b64", "url", "err", "proto", "noisy"] {
        let answer = call(
            &serve.client,
            "call_tool",
            json!({"tool": format!("svc.{tool}"), "arguments": {}}),
        )
        .await;
        answers.push((format!("call_tool svc.{tool}"), answer));
    }
    let script = "for f in [svc.plain, svc.b64, svc.url, svc.err, svc.proto, svc.noisy]:\n    try:\n        print(f())\n    except Exception as e:\n        print('error:', e)\n";
    let answer = call(&serve.client, "execute_code", json!({"code": script})).await;
    answers.push(("a script".to_owned(), answer));
    serve.stop().await;

    // Passthrough, with JSON logs.
    project.config("passthrough", &rest);
    let json_log = project.path().join("serve-json.log");
    let serve = project
        .serve(&["--log-level", "debug", "--json"], &env, Some(&json_log))
        .await;
    for tool in ["plain", "b64", "url", "err", "proto", "noisy"] {
        let answer = call(&serve.client, &format!("svc__{tool}"), json!({})).await;
        answers.push((format!("passthrough svc__{tool}"), answer));
    }
    serve.stop().await;

    let mut leaks = Vec::new();
    let mut sinks: Vec<(String, Vec<u8>)> = answers
        .iter()
        .map(|(what, answer)| (what.clone(), answer.to_string().into_bytes()))
        .collect();
    sinks.push(("serve's text log".to_owned(), read(&text_log)));
    sinks.push(("serve's JSON log".to_owned(), read(&json_log)));
    sinks.push(("the journal".to_owned(), project.journal_bytes()));
    for (sink, bytes) in &sinks {
        for (form, name) in forms.iter().zip(["plain", "base64", "URL-encoded"]) {
            if contains(bytes, form) || contains(bytes, "CANARY") {
                leaks.push(format!("{sink}: the secret, {name}"));
            }
        }
    }
    assert!(leaks.is_empty(), "the secret leaked:\n{}", leaks.join("\n"));

    // Not vacuous: each encoding came back redacted where it was answered,
    // and the server's stderr line was logged, redacted.
    for (what, answer) in &answers {
        let shows_marker = answer.to_string().contains("[REDACTED:svc-token]");
        if ["plain", "b64", "url", "err", "proto"]
            .iter()
            .any(|t| what.ends_with(t))
        {
            assert!(shows_marker, "{what}: no redaction marker: {answer}");
        }
    }
    for log in [&text_log, &json_log] {
        let text = String::from_utf8_lossy(&read(log)).into_owned();
        assert!(
            text.contains("token=[REDACTED:svc-token]"),
            "the server's stderr line is not in {}, redacted:\n{text}",
            log.display()
        );
    }
}

/// #43 (the architect's ruling on the audit, item 2): a panic message is a
/// log line, so `serve` runs a panic's payload through the CRD-003 redactor
/// (every encoding) before printing it; the location prints as is. The
/// test hook `CALLGATE_TEST_PANIC=after_secrets` (builds with test hooks)
/// makes serve panic once its secrets are loaded, with a message holding
/// the loaded secret plain, base64 and URL-encoded. Neither stderr nor the
/// JSON log holds any form of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_credential_a_panic_message_holds_no_secret() {
    let mock = StdioMock::new(&scenario());
    let project = Project::new();
    project.config(
        "code",
        &format!(
            "{}\n[[rule]]\nid = \"all\"\ntools = [\"*\"]\nverdict = \"allow\"\n",
            server("svc", &mock, "env = { ECHO_SECRET = \"secret:svc-token\" }")
        ),
    );
    let forms = [
        TOKEN.to_owned(),
        base64(TOKEN.as_bytes()),
        base64(TOKEN.as_bytes()).trim_end_matches('=').to_owned(),
        url_encoded(TOKEN),
    ];
    let mut wrong = Vec::new();
    for (what, args) in [
        ("the text log", &["--log-level", "debug"][..]),
        ("the JSON log", &["--log-level", "debug", "--json"][..]),
    ] {
        let log = project.path().join(format!("panic-{}.log", args.len()));
        let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
            .arg("serve")
            .args(args)
            .arg("--stdio")
            .current_dir(project.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", project.path())
            .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
            .env(
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )
            .env("CALLGATE_TEST_PANIC", "after_secrets")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::fs::File::create(&log).expect("log"))
            .kill_on_drop(true)
            .spawn()
            .expect("serve");
        let status = tokio::time::timeout(super::common::LIMIT, child.wait_with_output())
            .await
            .map(|output| output.map(|o| o.status));
        let stderr = read(&log);
        let text = String::from_utf8_lossy(&stderr);
        match status {
            Ok(Ok(status)) if !status.success() && text.contains("panicked") => {}
            other => {
                wrong.push(format!(
                    "{what}: serve did not panic under CALLGATE_TEST_PANIC=after_secrets \
                     ({other:?}):\n{text}"
                ));
                continue;
            }
        }
        for form in &forms {
            if contains(&stderr, form) {
                wrong.push(format!("{what}: holds `{form}`:\n{text}"));
            }
        }
    }
    drop(mock);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
