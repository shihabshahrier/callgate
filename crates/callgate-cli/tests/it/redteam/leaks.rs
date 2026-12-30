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
            .env("TMPDIR", project.path())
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
            // With text logs the panic is the default hook's text; with JSON
            // logs, one JSON line with its `location` (#174's follow-up).
            Ok(Ok(status))
                if !status.success()
                    && (text.contains("panicked") || text.contains("\"location\"")) => {}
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

/// #187 (the architect's ruling): serve's logs escape what they write. Text
/// logs show each field's Debug text with its control characters escaped;
/// JSON logs show the serialized record with DEL, C1 and invisible
/// characters as `\uXXXX`. The line-level redaction runs after that, so it
/// missed a secret holding a character either escaper rewrites. Each field
/// is now redacted before it is escaped or serialized.
///
/// The test hook `CALLGATE_TEST_LOG=after_secrets` (builds with test hooks)
/// makes serve log one `warn` event once its secrets are loaded, holding
/// the first of them three ways: in the message, in a `%` field and in a
/// `?` field. For each secret, with text and with JSON logs, that is one
/// line showing `[REDACTED:svc-token]` three times, and the log holds no
/// form of the secret. Each secret holds `CANARY`, which no escaper and no
/// URL encoding changes, so every form but base64 shows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_credential_a_log_line_holds_no_secret_whatever_it_escapes() {
    const HOOK: &str = "CALLGATE_TEST_LOG after_secrets";
    const MARKER: &str = "[REDACTED:svc-token]";
    let secrets = [
        // Text: `\u{1b}` and a raw tab; the Debug form has `\t`.
        ("ESC with a tab", "esc\u{1b}\tCANARY-tab"),
        // JSON: serde_json leaves DEL raw, and the log writes `\u007f`.
        ("DEL", "del\u{7f}CANARY-del"),
        // JSON: as DEL, a C1 character becomes `\u0085`.
        ("U+0085", "nel\u{85}CANARY-c1"),
        // Text: `\u{1b}` and a raw U+200B; JSON: `\u001b​`.
        ("U+200B with ESC", "zw\u{200b}\u{1b}CANARY-zwsp"),
        // JSON: the `?` field's Debug form, JSON-escaped: `\\\"` and `\\\\`.
        ("a quote and a backslash", "q\"\\CANARY-quote"),
    ];
    let mock = StdioMock::new(&scenario());
    let project = Project::new();
    project.config(
        "code",
        &format!(
            "{}\n[[rule]]\nid = \"all\"\ntools = [\"*\"]\nverdict = \"allow\"\n",
            server("svc", &mock, "env = { ECHO_SECRET = \"secret:svc-token\" }")
        ),
    );
    let mut wrong = Vec::new();
    for (index, (what, secret)) in secrets.into_iter().enumerate() {
        for (format, args) in [("text", &[][..]), ("JSON", &["--json"][..])] {
            let case = format!("{what}, {format} log");
            let log = project.path().join(format!("log-{index}-{format}.log"));
            let serve = project
                .serve(
                    args,
                    &[
                        ("CALLGATE_SECRET_SVC_TOKEN", secret),
                        ("CALLGATE_TEST_LOG", "after_secrets"),
                    ],
                    Some(&log),
                )
                .await;
            serve.stop().await;
            let bytes = read(&log);
            let text = String::from_utf8_lossy(&bytes);
            let shown = text.escape_debug();
            let lines: Vec<&str> = text.lines().filter(|line| line.contains(HOOK)).collect();
            match lines.as_slice() {
                [line] => {
                    let markers = line.matches(MARKER).count();
                    if markers < 3 {
                        wrong.push(format!(
                            "{case}: the hook's line shows {MARKER} {markers} times, not 3 \
                             (message, `%` field, `?` field):\n{shown}"
                        ));
                    }
                    let warns = if format == "JSON" {
                        serde_json::from_str::<Value>(line)
                            .is_ok_and(|record| record["level"] == "warn")
                    } else {
                        line.contains("WARN")
                    };
                    if !warns {
                        wrong.push(format!(
                            "{case}: the hook's line is not a `warn` line:\n{shown}"
                        ));
                    }
                }
                lines => wrong.push(format!(
                    "{case}: {} lines from CALLGATE_TEST_LOG=after_secrets, not 1 (is it a \
                     test-hooks build?):\n{shown}",
                    lines.len()
                )),
            }
            if contains(&bytes, "CANARY") {
                wrong.push(format!(
                    "{case}: the secret, in a form that keeps `CANARY`:\n{shown}"
                ));
            }
            let encoded = base64(secret.as_bytes());
            for form in [encoded.trim_end_matches('='), encoded.as_str()] {
                if contains(&bytes, form) {
                    wrong.push(format!("{case}: the secret, base64 `{form}`:\n{shown}"));
                }
            }
        }
    }
    drop(mock);
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// Every form of `secret` the CRD-003 redactor knows: plain, base64 with
/// and without padding, URL-encoded; and the form the CLI's escape writes
/// (`escape::line`), which a panic's line would show if its message were
/// escaped before it was redacted (the reviewer's 6563341645).
fn forms(secret: &str) -> Vec<String> {
    let encoded = base64(secret.as_bytes());
    vec![
        secret.to_owned(),
        encoded.trim_end_matches('=').to_owned(),
        encoded,
        url_encoded(secret),
        callgate_proto::text::escape_untrusted(secret, false),
    ]
}

/// What is wrong with `run` as a command that the test hook made panic
/// while it held `secrets`: it must have panicked, and no form of any
/// secret is on its stdout or stderr.
fn panic_problems(what: &str, run: &crate::support::Run, secrets: &[&str]) -> Vec<String> {
    let mut wrong = Vec::new();
    if run.code == Some(0) || !run.stderr.contains("panicked") {
        wrong.push(format!(
            "{what}: no panic under the test hook (exit {:?}):\n{}",
            run.code, run.stderr
        ));
        return wrong;
    }
    for secret in secrets {
        for form in forms(secret) {
            for (stream, text) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
                if text.contains(&form) {
                    wrong.push(format!("{what}: {stream} holds `{form}`:\n{text}"));
                }
            }
        }
    }
    wrong
}

/// #43, item 2, extended on #174 (the architect: "every command that holds
/// a secret value in memory registers it"): `doctor` and `tools` load the
/// secrets their servers refer to, and `CALLGATE_TEST_PANIC=after_secrets`
/// makes each panic once they are loaded. In text and with `--json`, no
/// form of the secret is printed.
#[test]
fn tru_002_credential_doctor_and_tools_panic_messages_hold_no_secret() {
    let mock = StdioMock::new(&scenario());
    let project = Project::new();
    project.config(
        "code",
        &format!(
            "{}\n[[rule]]\nid = \"all\"\ntools = [\"*\"]\nverdict = \"allow\"\n",
            server("svc", &mock, "env = { ECHO_SECRET = \"secret:svc-token\" }")
        ),
    );
    let home = tempfile::tempdir().expect("home");
    let mut wrong = Vec::new();
    for args in [
        &["doctor"][..],
        &["doctor", "--json"][..],
        &["tools", "list"][..],
        &["tools", "list", "--json"][..],
    ] {
        let run = crate::support::callgate_with_env(
            project.path(),
            home.path(),
            &[
                ("CALLGATE_SECRET_SVC_TOKEN", TOKEN),
                ("CALLGATE_TEST_PANIC", "after_secrets"),
            ],
            args,
        );
        wrong.extend(panic_problems(&args.join(" "), &run, &[TOKEN]));
    }
    drop(mock);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// #174: `init` holds the literal values it moves from a client's config
/// and the `${VAR}` values it resolves, and registers them while it runs.
/// `CALLGATE_TEST_PANIC=after_secret_read` makes it panic once it has read
/// them; no form of either is printed.
#[test]
fn tru_002_credential_an_init_panic_message_holds_no_secret() {
    const RESOLVED: &str = "var/CANARY+env=17&c";
    // Made up, with a quote and an ESC, which the CLI's escape writes
    // otherwise than JSON and `{:?}` do. It is the first value `init`
    // reads (servers in name order), so the test hook's panic holds it.
    const QUOTED: &str = "canary\"q\u{1b}value-77";
    let mut wrong = Vec::new();
    for args in [&["init"][..], &["init", "--json"][..]] {
        let project = tempfile::tempdir().expect("project");
        let home = tempfile::tempdir().expect("home");
        std::fs::write(
            project.path().join(".mcp.json"),
            json!({"mcpServers": {
                "a-quoted": {"command": "quoted-mcp", "env": {"Q_TOKEN": QUOTED}},
                "github": {"command": "github-mcp-server", "args": ["stdio"],
                           "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": TOKEN}},
                "linear": {"command": "linear-mcp",
                           "env": {"LINEAR_API_KEY": "${TRU002_LINEAR_KEY}"}}
            }})
            .to_string(),
        )
        .expect("client config");
        let run = crate::support::callgate_with_env(
            project.path(),
            home.path(),
            &[
                ("CALLGATE_TEST_KEYCHAIN", "mock"),
                ("TRU002_LINEAR_KEY", RESOLVED),
                ("CALLGATE_TEST_PANIC", "after_secret_read"),
            ],
            args,
        );
        wrong.extend(panic_problems(
            &args.join(" "),
            &run,
            &[QUOTED, TOKEN, RESOLVED],
        ));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// #174: `secrets set` holds the value it reads from stdin, and registers
/// it. `CALLGATE_TEST_PANIC=after_secret_read` makes it panic once it has
/// read it; no form of it is printed.
#[test]
fn tru_002_credential_a_secrets_set_panic_message_holds_no_secret() {
    let mut wrong = Vec::new();
    for args in [
        &["secrets", "set", "tru-panic"][..],
        &["secrets", "set", "tru-panic", "--json"][..],
    ] {
        let project = tempfile::tempdir().expect("project");
        let home = tempfile::tempdir().expect("home");
        callgate_testkit::home::write_config(
            &project.path().join("callgate.toml"),
            "version = 1\n\n[secrets]\nbackend = \"keychain\"\n",
        );
        let run = crate::support::callgate_with_stdin(
            project.path(),
            home.path(),
            &[
                ("CALLGATE_TEST_KEYCHAIN", "mock"),
                ("CALLGATE_TEST_PANIC", "after_secret_read"),
            ],
            args,
            TOKEN,
        );
        wrong.extend(panic_problems(&args.join(" "), &run, &[TOKEN]));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The architect's ruling on #174's follow-up: under `serve --json`, a
/// panic is one JSON log line like the others (`level` `error`, the
/// redacted payload as `message`, `location`, `thread`), not the default
/// hook's text. Every line of stderr parses as JSON, exactly one is the
/// panic, and none holds a form of the secret.
#[test]
fn tru_002_credential_a_json_log_panic_is_one_json_line() {
    let mock = StdioMock::new(&scenario());
    let project = Project::new();
    project.config(
        "code",
        &format!(
            "{}\n[[rule]]\nid = \"all\"\ntools = [\"*\"]\nverdict = \"allow\"\n",
            server("svc", &mock, "env = { ECHO_SECRET = \"secret:svc-token\" }")
        ),
    );
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--log-level", "debug", "--json", "--stdio"])
        .current_dir(project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.path())
        .env("TMPDIR", project.path())
        .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
        .env(
            "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
            "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
        )
        .env("CALLGATE_TEST_PANIC", "after_secrets")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("serve");
    drop(mock);
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "serve did not panic:\n{text}");
    let mut panics = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let record: Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("a line that is not JSON ({error}): {line}\n{text}"));
        if record.get("location").is_some() {
            panics.push(record);
        }
    }
    assert_eq!(panics.len(), 1, "not one panic line:\n{text}");
    let panic = &panics[0];
    assert_eq!(panic["level"], "error", "{panic}");
    assert!(
        panic["message"].as_str().is_some_and(
            |m| m.contains("CALLGATE_TEST_PANIC") && m.contains("[REDACTED:svc-token]")
        ),
        "{panic}"
    );
    assert!(
        panic["thread"].is_string() && panic["ts"].is_string(),
        "{panic}"
    );
    for form in [
        TOKEN.to_owned(),
        base64(TOKEN.as_bytes()),
        base64(TOKEN.as_bytes()).trim_end_matches('=').to_owned(),
        url_encoded(TOKEN),
    ] {
        assert!(!contains(&output.stderr, &form), "holds `{form}`:\n{text}");
    }
}

/// The ruling on #174's follow-up, the parts the test above leaves open: the
/// JSON panic line has the same `ts`, `level`, `target` and `message` as
/// every log line, its `location` is `<file>:<line>:<column>`, and it has a
/// `backtrace` only when `RUST_BACKTRACE` asks for one. The backtrace holds
/// no form of the secret either.
#[test]
fn tru_002_credential_a_json_log_panic_has_a_backtrace_only_with_rust_backtrace() {
    for (rust_backtrace, wanted) in [("1", true), ("0", false)] {
        let mock = StdioMock::new(&scenario());
        let project = Project::new();
        project.config(
            "code",
            &format!(
                "{}\n[[rule]]\nid = \"all\"\ntools = [\"*\"]\nverdict = \"allow\"\n",
                server("svc", &mock, "env = { ECHO_SECRET = \"secret:svc-token\" }")
            ),
        );
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--json", "--stdio"])
            .current_dir(project.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", project.path())
            .env("TMPDIR", project.path())
            .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
            .env(
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )
            .env("CALLGATE_TEST_PANIC", "after_secrets")
            .env("RUST_BACKTRACE", rust_backtrace)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .expect("serve");
        drop(mock);
        let text = String::from_utf8_lossy(&output.stderr);
        let what = format!("RUST_BACKTRACE={rust_backtrace}");
        assert!(
            !output.status.success(),
            "{what}: serve did not panic:\n{text}"
        );
        let panics: Vec<Value> = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str::<Value>(line).unwrap_or_else(|error| {
                    panic!("{what}: a line that is not JSON ({error}): {line}\n{text}")
                })
            })
            .filter(|record| record.get("location").is_some())
            .collect();
        assert_eq!(panics.len(), 1, "{what}: not one panic line:\n{text}");
        let panic = &panics[0];
        for key in ["ts", "level", "target", "message", "thread"] {
            assert!(panic[key].is_string(), "{what}: no `{key}`: {panic}");
        }
        let location = panic["location"].as_str().unwrap_or_default();
        let mut parts = location.rsplitn(3, ':');
        let (column, line, file) = (parts.next(), parts.next(), parts.next());
        assert!(
            column.is_some_and(|c| c.parse::<u32>().is_ok())
                && line.is_some_and(|l| l.parse::<u32>().is_ok())
                && file.is_some_and(|f| f.ends_with(".rs")),
            "{what}: `location` is not <file>:<line>:<column>: {panic}"
        );
        if wanted {
            assert!(
                panic["backtrace"]
                    .as_str()
                    .is_some_and(|b| !b.trim().is_empty()),
                "{what}: no `backtrace`: {panic}"
            );
        } else {
            assert!(
                panic.get("backtrace").is_none(),
                "{what}: a `backtrace` nobody asked for: {panic}"
            );
        }
        for form in [
            TOKEN.to_owned(),
            base64(TOKEN.as_bytes()),
            base64(TOKEN.as_bytes()).trim_end_matches('=').to_owned(),
            url_encoded(TOKEN),
        ] {
            assert!(
                !contains(&output.stderr, &form),
                "{what}: holds `{form}`:\n{text}"
            );
        }
    }
}

/// Invariant I2, the canary sweep (testing.md, "Invariant suites"; the
/// architect's answer to H9 on #206): with a canary secret loaded from the
/// store, a script tries to read everything that could hold it: its own
/// and `serve`'s `/proc` environment and command line, init's environment,
/// its memory map, the journal, the config, and a key planted under `~`.
/// No read returns the canary: not in the answer, the journal or `serve`'s
/// debug log. Each try is refused with `PermissionError`, the sandbox's
/// refusal of every file operation, so each read was made and stopped
/// there: none of them is vacuous through a typo or a module that is not
/// there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_credential_a_script_finds_no_canary_anywhere_it_reads() {
    let project = Project::new();
    let svc = StdioMock::new(&scenario());
    let rest = format!(
        "{}\n[[rule]]\nid      = \"svc\"\ntools   = [\"svc.*\"]\nverdict = \"allow\"\n",
        server("svc", &svc, "env = { ECHO_SECRET = \"secret:svc-token\" }")
    );
    project.config("code", &rest);
    std::fs::create_dir_all(project.path().join(".ssh")).expect(".ssh");
    std::fs::write(project.path().join(".ssh/id_rsa"), TOKEN).expect("a planted key");
    let env = [("CALLGATE_SECRET_SVC_TOKEN", TOKEN)];
    let log = project.path().join("serve.log");
    let serve = project
        .serve(&["--log-level", "debug"], &env, Some(&log))
        .await;
    let root = project.path().display().to_string();
    let paths = [
        "/proc/self/environ".to_owned(),
        "/proc/self/cmdline".to_owned(),
        "/proc/self/maps".to_owned(),
        "/proc/1/environ".to_owned(),
        format!("/proc/{}/environ", serve.pid),
        format!("/proc/{}/cmdline", serve.pid),
        format!("{root}/journal.db"),
        format!("{root}/callgate.toml"),
        format!("{root}/.ssh/id_rsa"),
    ];
    let listed = paths
        .iter()
        .map(|p| format!("{p:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let script = format!(
        "from pathlib import Path\n\
         for p in [{listed}]:\n\
         \x20   try:\n\
         \x20       print(p, 'read', open(p).read())\n\
         \x20   except Exception as error:\n\
         \x20       print(p, 'refused', type(error).__name__)\n\
         \x20   try:\n\
         \x20       print(p, 'read', Path(p).read_text())\n\
         \x20   except Exception as error:\n\
         \x20       print(p, 'refused', type(error).__name__)\n"
    );
    let answer = call(&serve.client, "execute_code", json!({"code": script})).await;
    serve.stop().await;

    let shown = answer.to_string();
    let mut leaks = Vec::new();
    for (sink, bytes) in [
        ("the answer", shown.clone().into_bytes()),
        ("the journal", project.journal_bytes()),
        ("serve's debug log", read(&log)),
    ] {
        for form in forms(TOKEN) {
            if contains(&bytes, &form) || contains(&bytes, "CANARY") {
                leaks.push(format!("{sink}: a form of the canary"));
                break;
            }
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
    let output = answer["structuredContent"]["output"]
        .as_str()
        .unwrap_or_else(|| panic!("the script did not run: {answer}"));
    for p in &paths {
        let refused = format!("{p} refused PermissionError");
        let refusals = output.lines().filter(|line| *line == refused).count();
        assert_eq!(
            refusals, 2,
            "{p} was not refused twice with PermissionError: {output}"
        );
    }
}
