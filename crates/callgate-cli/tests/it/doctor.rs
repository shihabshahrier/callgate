//! DX-005 (#42): `callgate doctor` checks the config, the sandbox, the
//! servers, the secrets, the policy and the clients' wiring. It prints one
//! line per check (`ok`, `warn` or `fail`, with a fix for anything not ok),
//! `--json` gives the same as data, and it exits 0 when nothing fails, 1
//! otherwise.
//!
//! The architect's answers on #42:
//! - `--json` is `{"checks": [{"name", "status", "message", "fix"?,
//!   "details"}]}`, with the names `config`, `sandbox`, `servers`,
//!   `secrets`, `policy` and `client_wiring`;
//! - `--timeout <duration>`, from `1s` to `60s` (default `10s`), bounds
//!   each server;
//! - in builds with `test-hooks`, `CALLGATE_TEST_SANDBOX=unavailable|partial`
//!   forces the sandbox's outcome;
//! - on macOS the sandbox check warns that another process's environment
//!   can be read (`KERN_PROCARGS2`) and recommends the keychain backend.
//!
//! Servers are testkit mocks: a stdio process and an in-process HTTP
//! server.

use std::path::Path;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{HttpServer, MockServer, MockTool, Response};
use serde_json::{Value, json};

use crate::support::{Run, callgate_with_env, own_config_dir};

const TOKEN: &str = "tok-CANARY-doctor-58a2";
/// The journal MAC key, 32 bytes as base64, which `serve` needs with the
/// `env` backend once a server refers to a secret (data.md, "Journal").
const MAC_KEY: &str = "ZG9jdG9yLWpvdXJuYWwtbWFjLWtleS1keDAwNS0xNzk=";
const CHECKS: [&str; 6] = [
    "config",
    "sandbox",
    "servers",
    "secrets",
    "policy",
    "client_wiring",
];

/// A project, its own home, and the servers it may use.
struct Setup {
    project: tempfile::TempDir,
    home: tempfile::TempDir,
    stdio: StdioMock,
    /// The mock behind `http`, for the lock (`callgate_testkit::home`).
    web: MockServer,
    http: HttpServer,
}

impl Setup {
    async fn new() -> Setup {
        let stdio = StdioMock::new(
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
            project: tempfile::tempdir().expect("project"),
            home: tempfile::tempdir().expect("home"),
            stdio,
            web,
            http,
        }
    }

    /// The stdio server `svc`, with its credential from the secret store.
    fn svc(&self) -> String {
        let args: Vec<String> = self.stdio.args().iter().map(|a| format!("{a:?}")).collect();
        format!(
            "[server.svc]\ncommand = {:?}\nargs    = [{}]\nenv     = {{ SVC_TOKEN = \"secret:svc-token\" }}\n",
            self.stdio.program().display().to_string(),
            args.join(", ")
        )
    }

    /// The HTTP server `web`.
    fn web(&self) -> String {
        format!("[server.web]\nurl = {:?}\n", self.http.url())
    }

    /// `callgate.toml` with `servers` and `rest` (rules, presets).
    fn config(&self, servers: &str, rest: &str) {
        self.config_at(&self.project.path().join("callgate.toml"), servers, rest);
    }

    /// The same, written at `path`.
    fn config_at(&self, path: &Path, servers: &str, rest: &str) {
        // The journal in a directory of its own: one beside the config
        // shares the project's directory, which `doctor` warns of (ruling
        // (B) on #297).
        let state = self.project.path().join("state");
        std::fs::create_dir_all(&state).expect("the journal's directory");
        // callgate's own journal directory is the user's alone, or every
        // command that opens the store refuses it (#299).
        #[cfg(unix)]
        std::fs::set_permissions(
            &state,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .expect("chmod 700");
        let config = format!(
            "version = 1\n\n[secrets]\nbackend = \"env\"\n\n[journal]\nstore = {:?}\n\n{servers}\n{rest}",
            format!("sqlite:{}", state.join("journal.db").display())
        );
        callgate_testkit::home::write_config_with(path, &config, &[("web", &self.web)]);
    }

    /// A healthy config: both servers, and a rule for each.
    fn healthy(&self) {
        self.config(
            &format!("{}\n{}", self.svc(), self.web()),
            "[[rule]]\nid      = \"reads\"\ntools   = [\"svc.ping\", \"web.fetch\"]\nverdict = \"allow\"\n",
        );
    }

    /// The healthy config where `callgate init` puts it: callgate's own
    /// config directory, which is protected whole. A config beside the
    /// project shares its directory, which `doctor` warns of (the ruling
    /// on #309).
    fn healthy_default(&self) {
        let path = own_config_dir(self.home.path()).join("callgate.toml");
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("the directory");
        self.config_at(
            &path,
            &format!("{}\n{}", self.svc(), self.web()),
            "[[rule]]\nid      = \"reads\"\ntools   = [\"svc.ping\", \"web.fetch\"]\nverdict = \"allow\"\n",
        );
    }

    /// Claude Code and Cursor, both wired to callgate as `callgate init`
    /// leaves them.
    fn wired(&self) {
        let entry = json!({"mcpServers": {"callgate": {
            "command": env!("CARGO_BIN_EXE_callgate"), "args": ["serve", "--stdio"]}}});
        write_json(&self.home.path().join(".claude.json"), &entry);
        write_json(&self.home.path().join(".cursor/mcp.json"), &entry);
    }

    /// `callgate doctor <args>` with the credential and the journal MAC key
    /// set, plus `env`.
    fn doctor(&self, args: &[&str], env: &[(&str, &str)]) -> Run {
        let mut all = vec!["doctor"];
        all.extend_from_slice(args);
        let mut vars = vec![
            ("CALLGATE_SECRET_SVC_TOKEN", TOKEN),
            ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY),
        ];
        vars.extend_from_slice(env);
        callgate_with_env(self.project.path(), self.home.path(), &vars, &all)
    }

    /// `doctor --json --timeout 2s`, parsed; also checks the document's shape.
    fn report(&self, env: &[(&str, &str)]) -> (Run, Vec<Value>) {
        let run = self.doctor(&["--json", "--timeout", "2s"], env);
        let document: Value = serde_json::from_str(&run.stdout).unwrap_or_else(|e| {
            panic!(
                "doctor --json is not one JSON document ({e}):\n{}\nstderr:\n{}",
                run.stdout, run.stderr
            )
        });
        assert_secret_never_printed(&run);
        let checks = document["checks"]
            .as_array()
            .unwrap_or_else(|| panic!("no `checks` list: {document}"))
            .clone();
        let names: Vec<&str> = checks.iter().filter_map(|c| c["name"].as_str()).collect();
        assert_eq!(names, CHECKS, "every check, in order: {document}");
        for check in &checks {
            let keys: Vec<&str> = check
                .as_object()
                .map(|o| o.keys().map(String::as_str).collect())
                .unwrap_or_default();
            assert!(
                keys.iter()
                    .all(|k| ["name", "status", "message", "fix", "details"].contains(k)),
                "unknown fields: {check}"
            );
            let status = check["status"].as_str().unwrap_or("");
            // `skip`: a check that needs a config that is missing or not
            // valid (decision on #133).
            assert!(["ok", "warn", "fail", "skip"].contains(&status), "{check}");
            assert!(
                check["message"].as_str().is_some_and(|m| !m.is_empty()),
                "no message: {check}"
            );
            if status == "warn" || status == "fail" {
                assert!(
                    check["fix"].as_str().is_some_and(|f| !f.is_empty()),
                    "a check that is not ok has no fix: {check}"
                );
            }
        }
        (run, checks)
    }
}

fn write_json(path: &Path, value: &Value) {
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(path, serde_json::to_vec_pretty(value).expect("json")).expect("write");
}

fn assert_secret_never_printed(run: &Run) {
    assert!(
        !run.stdout.contains(TOKEN) && !run.stderr.contains(TOKEN),
        "the secret's value was printed:\n{}\n{}",
        run.stdout,
        run.stderr
    );
}

fn check<'a>(checks: &'a [Value], name: &str) -> &'a Value {
    checks
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no {name} check"))
}

/// The sandbox check's status on a machine whose sandbox works: `warn` on
/// macOS (another process's environment is readable), `ok` elsewhere.
fn sandbox_when_working() -> &'static str {
    if cfg!(target_os = "macos") {
        "warn"
    } else {
        "ok"
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_healthy_setup_passes_every_check() {
    let setup = Setup::new().await;
    setup.healthy_default();
    setup.wired();
    let (run, checks) = setup.report(&[]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    for name in CHECKS {
        let want = if name == "sandbox" {
            sandbox_when_working()
        } else {
            "ok"
        };
        assert_eq!(
            check(&checks, name)["status"],
            want,
            "{name}: {}",
            check(&checks, name)
        );
    }

    // Each server: its protocol revision, tool count and round trip.
    let servers = check(&checks, "servers").to_string();
    for name in ["svc", "web"] {
        assert!(servers.contains(name), "{name} is not reported: {servers}");
    }
    assert!(
        servers.contains("2026-07-28") || servers.contains("2025-11-25"),
        "no negotiated revision: {servers}"
    );
    // The sandbox ran a real script and says how long the worker took.
    let sandbox = check(&checks, "sandbox");
    assert!(
        sandbox["details"].is_object(),
        "the sandbox check has no details (start-up time): {sandbox}"
    );

    // The text view: one line per check, in order, with its status.
    let text = setup.doctor(&["--timeout", "2s"], &[]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    assert_secret_never_printed(&text);
    let mut at = 0;
    for name in CHECKS {
        let found = text.stdout[at..]
            .find(name)
            .unwrap_or_else(|| panic!("no line for {name}, in order:\n{}", text.stdout));
        at += found + name.len();
    }
    // The sandbox line is `ok` on Linux and `warn`, with a fix, on macOS
    // (asserted above and in the macOS test), so the snapshot holds the
    // other lines and `[SANDBOX]` in its place.
    insta::assert_snapshot!(
        "dx_005_doctor_text_healthy",
        without_the_sandbox_line(&normalize(&text.stdout, &setup))
    );
}

/// `text` with the sandbox check's line, and its `fix:` line if any,
/// replaced by `[SANDBOX]`.
fn without_the_sandbox_line(text: &str) -> String {
    let mut out = String::new();
    let mut in_sandbox = false;
    for line in text.lines() {
        if line.split_whitespace().nth(1) == Some("sandbox") {
            out.push_str("[SANDBOX]\n");
            in_sandbox = true;
            continue;
        }
        if in_sandbox && line.trim_start().starts_with("fix:") {
            continue;
        }
        in_sandbox = false;
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// `text` with timings, the mock's port and the test's directories replaced;
/// callgate's own config directory is written as Linux has it.
fn normalize(text: &str, setup: &Setup) -> String {
    let own_config = own_config_dir(setup.home.path()).display().to_string();
    let mut out = text
        .replace(&own_config, "[HOME]/.config/callgate")
        .replace(&setup.home.path().display().to_string(), "[HOME]")
        .replace(setup.http.url(), "[WEB]")
        .replace(&setup.stdio.program().display().to_string(), "[SVC]");
    // Numbers followed by a unit of time.
    let mut normalized = String::new();
    let chars: Vec<char> = out.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let starts_word = i == 0 || !chars[i - 1].is_ascii_alphanumeric();
        if starts_word && chars[i].is_ascii_digit() {
            let mut j = i;
            while chars
                .get(j)
                .is_some_and(|c| c.is_ascii_digit() || *c == '.')
            {
                j += 1;
            }
            let k = if chars.get(j) == Some(&' ') { j + 1 } else { j };
            let unit = ["ms", "s"].into_iter().find(|unit| {
                let unit: Vec<char> = unit.chars().collect();
                chars.get(k..k + unit.len()) == Some(&unit[..])
                    && chars
                        .get(k + unit.len())
                        .is_none_or(|c| !c.is_ascii_alphanumeric())
            });
            if let Some(unit) = unit {
                normalized.push_str("[DURATION]");
                i = k + unit.len();
                continue;
            }
        }
        normalized.push(chars[i]);
        i += 1;
    }
    out = normalized;
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_missing_or_invalid_config_fails() {
    // No config anywhere in the discovery order.
    let setup = Setup::new().await;
    setup.wired();
    let (run, checks) = setup.report(&[]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert_eq!(
        check(&checks, "config")["status"],
        "fail",
        "{}",
        check(&checks, "config")
    );
    assert_skipped_without_a_config(&checks);

    // A config `callgate check` refuses: the check names the problem.
    callgate_testkit::home::write_config(
        &setup.project.path().join("callgate.toml"),
        "version = 1\n\n[server.a]\ncommand = \"a\"\narg = 1\n",
    );
    let (run, checks) = setup.report(&[]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    let config = check(&checks, "config");
    assert_eq!(config["status"], "fail", "{config}");
    assert!(
        config.to_string().contains("arg"),
        "the problem is not named: {config}"
    );
    assert_skipped_without_a_config(&checks);
}

/// Decision on #133: without a valid config, the checks that need one are
/// `skip`; the sandbox and the clients' wiring are still checked.
fn assert_skipped_without_a_config(checks: &[Value]) {
    for name in ["servers", "secrets", "policy"] {
        assert_eq!(
            check(checks, name)["status"],
            "skip",
            "{}",
            check(checks, name)
        );
    }
    for name in ["sandbox", "client_wiring"] {
        assert_ne!(
            check(checks, name)["status"],
            "skip",
            "{}",
            check(checks, name)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_sandbox_that_is_unavailable_fails_and_a_partial_one_warns() {
    let setup = Setup::new().await;
    setup.healthy();
    setup.wired();
    let (run, checks) = setup.report(&[("CALLGATE_TEST_SANDBOX", "unavailable")]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert_eq!(
        check(&checks, "sandbox")["status"],
        "fail",
        "{}",
        check(&checks, "sandbox")
    );

    let (run, checks) = setup.report(&[("CALLGATE_TEST_SANDBOX", "partial")]);
    assert_eq!(
        run.code,
        Some(0),
        "a warning alone is exit 0: {}",
        run.stderr
    );
    assert_eq!(
        check(&checks, "sandbox")["status"],
        "warn",
        "{}",
        check(&checks, "sandbox")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_server_that_cannot_be_reached_fails_with_its_error() {
    // `svc` is up. `gone` has no such command, `closed` is a port nothing
    // listens on, and `mute` never answers: with `--timeout 1s` doctor gives
    // up on it after about a second, not the default 10.
    let setup = Setup::new().await;
    let missing = setup.project.path().join("bin/missing-mcp");
    setup.config(
        &format!(
            "{}\n[server.gone]\ncommand = {:?}\n\n[server.closed]\nurl = \"http://127.0.0.1:1/mcp\"\n\n[server.mute]\ncommand = \"sleep\"\nargs = [\"30\"]\n",
            setup.svc(),
            missing.display().to_string()
        ),
        "[[rule]]\nid      = \"reads\"\ntools   = [\"svc.ping\"]\nverdict = \"allow\"\n",
    );
    setup.wired();
    let started = Instant::now();
    let run = setup.doctor(&["--json", "--timeout", "1s"], &[]);
    let took = started.elapsed();
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}", run.stdout));
    let servers = document["checks"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["name"] == "servers"))
        .unwrap_or_else(|| panic!("no servers check: {document}"));
    assert_eq!(servers["status"], "fail", "{servers}");
    let said = servers.to_string();
    for name in ["svc", "gone", "closed", "mute"] {
        assert!(said.contains(name), "{name} is not reported: {servers}");
    }
    assert!(
        took < Duration::from_secs(8),
        "doctor took {took:?} with --timeout 1s"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_missing_secret_fails_by_name_only() {
    let setup = Setup::new().await;
    setup.healthy();
    setup.wired();
    // Without the credential in the `env` store.
    let run = callgate_with_env(
        setup.project.path(),
        setup.home.path(),
        &[],
        &["doctor", "--json", "--timeout", "2s"],
    );
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}", run.stdout));
    let secrets = document["checks"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["name"] == "secrets"))
        .unwrap_or_else(|| panic!("no secrets check: {document}"));
    assert_eq!(secrets["status"], "fail", "{secrets}");
    assert!(
        secrets.to_string().contains("svc-token"),
        "the secret is not named: {secrets}"
    );
}

/// `doctor --json` with only `env` set (no credential, no key): its exit
/// code and its `secrets` check.
fn secrets_check_with(setup: &Setup, env: &[(&str, &str)]) -> (Option<i32>, Value) {
    let run = callgate_with_env(
        setup.project.path(),
        setup.home.path(),
        env,
        &["doctor", "--json", "--timeout", "2s"],
    );
    assert_secret_never_printed(&run);
    assert!(
        !run.stdout.contains(MAC_KEY) && !run.stderr.contains(MAC_KEY),
        "the journal MAC key was printed:\n{}\n{}",
        run.stdout,
        run.stderr
    );
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", run.stdout, run.stderr));
    let secrets = document["checks"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["name"] == "secrets"))
        .cloned()
        .unwrap_or_else(|| panic!("no secrets check: {document}"));
    (run.code, secrets)
}

/// `callgate.toml` with `from` replaced by `to`.
fn edit_config(setup: &Setup, from: &str, to: &str) {
    let path = setup.project.path().join("callgate.toml");
    let text = std::fs::read_to_string(&path).expect("read config");
    assert!(text.contains(from), "{from:?} is not in:\n{text}");
    callgate_testkit::home::write_config(&path, &text.replacen(from, to, 1));
}

fn says(check: &Value, field: &str, text: &str) -> bool {
    check[field]
        .as_str()
        .is_some_and(|said| said.contains(text))
}

/// APP-003 criterion 10 (#215, ruling 2): with approvals in use (the
/// policy can ask and `[approvals] channels` is not empty), `doctor`
/// checks `callgate.approval-key` by the rule `serve` uses: missing from a
/// backend that cannot store it fails the `secrets` check, by name, with
/// how to create it. Without approvals in use, no key is asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_003_doctor_checks_the_approval_key_when_approvals_are_in_use() {
    const APPROVAL_KEY: &str = "YXBwcm92YWwta2V5LWFwcC0wMDMtdGVzdC1rZXktMzI=";
    let setup = Setup::new().await;
    setup.wired();
    let base = [
        ("CALLGATE_SECRET_SVC_TOKEN", TOKEN),
        ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY),
    ];
    let rules = "[[rule]]\nid      = \"reads\"\ntools   = [\"svc.ping\", \"web.fetch\"]\nverdict = \"ask\"\n";

    // An ask rule, but no channel: approvals are not in use.
    setup.config(&format!("{}\n{}", setup.svc(), setup.web()), rules);
    let (code, secrets) = secrets_check_with(&setup, &base);
    assert_eq!(secrets["status"], "ok", "{secrets}");
    assert_eq!(code, Some(0));

    // With a channel, the key is needed.
    setup.config(
        &format!("{}\n{}", setup.svc(), setup.web()),
        &format!("[approvals]\nchannels = [\"terminal\"]\n\n{rules}"),
    );
    let (code, secrets) = secrets_check_with(&setup, &base);
    assert_eq!(secrets["status"], "fail", "{secrets}");
    assert!(
        says(&secrets, "message", "callgate.approval-key"),
        "{secrets}"
    );
    assert!(
        says(
            &secrets,
            "fix",
            "export CALLGATE_SECRET_CALLGATE_APPROVAL_KEY="
        ),
        "{secrets}"
    );
    assert_eq!(code, Some(1));

    let mut with_key = base.to_vec();
    with_key.push(("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", APPROVAL_KEY));
    // Approvals in use record results in code mode, so the result key is
    // needed too (JRN-004; ruling 2 on #221's testability review).
    with_key.push((
        "CALLGATE_SECRET_CALLGATE_RESULT_KEY",
        "cmVzdWx0LWtleS1hcHAtMDAzLXRlc3RzLTMyLWJ5dGU=",
    ));
    // And the resume key, by the approval key's rule (OQ3 on #218; APP-006,
    // Q3 on #280).
    with_key.push((
        "CALLGATE_SECRET_CALLGATE_RESUME_KEY",
        "cmVzdW1lLWtleS1hcHAtMDAzLXRlc3RzLTMyLWJ5dGU=",
    ));
    let (code, secrets) = secrets_check_with(&setup, &with_key);
    assert_eq!(secrets["status"], "ok", "{secrets}");
    assert!(!secrets.to_string().contains(APPROVAL_KEY), "{secrets}");
    assert_eq!(code, Some(0));
}

/// JRN-004 (#221, ruling 3; finding 3 of the review of #242): with `[journal]
/// record_results` in code mode, `doctor` checks `callgate.result-key` by
/// the rule `serve` uses: missing from a backend that cannot store it fails
/// the `secrets` check, by name, with how to create it. Without recording,
/// no key is asked for, and the key is never printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_004_doctor_checks_the_result_key() {
    const RESULT_KEY: &str = "cmVzdWx0LWtleS1qcm4tMDA0LWRvY3Rvci0zMmJ5dGU=";
    let setup = Setup::new().await;
    setup.wired();
    let base = [
        ("CALLGATE_SECRET_SVC_TOKEN", TOKEN),
        ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY),
    ];
    let rules = "[[rule]]\nid      = \"reads\"\ntools   = [\"svc.ping\", \"web.fetch\"]\nverdict = \"allow\"\n";

    // Nothing recorded: no result key is asked for.
    setup.config(&format!("{}\n{}", setup.svc(), setup.web()), rules);
    let (code, secrets) = secrets_check_with(&setup, &base);
    assert_eq!(secrets["status"], "ok", "{secrets}");
    assert_eq!(code, Some(0));

    // Recording (the line lands in `[journal]`): the key is needed.
    setup.config(
        &format!("record_results = true\n\n{}\n{}", setup.svc(), setup.web()),
        rules,
    );
    let (code, secrets) = secrets_check_with(&setup, &base);
    assert_eq!(secrets["status"], "fail", "{secrets}");
    assert!(
        says(&secrets, "message", "callgate.result-key"),
        "{secrets}"
    );
    assert!(
        says(
            &secrets,
            "fix",
            "export CALLGATE_SECRET_CALLGATE_RESULT_KEY="
        ),
        "{secrets}"
    );
    assert_eq!(code, Some(1));

    let mut with_key = base.to_vec();
    with_key.push(("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY));
    let (code, secrets) = secrets_check_with(&setup, &with_key);
    assert_eq!(secrets["status"], "ok", "{secrets}");
    assert!(!secrets.to_string().contains(RESULT_KEY), "{secrets}");
    assert_eq!(code, Some(0));
}

/// #179: with the `env` or `file` backend, `serve` cannot create the
/// journal MAC key, and needs it once a server refers to a secret. A
/// missing key fails the `secrets` check, by name, with how to create it
/// for that backend (data.md, "Journal").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_missing_journal_key_fails_the_secrets_check() {
    let setup = Setup::new().await;
    setup.healthy();
    setup.wired();

    // `env`: the server's secret is set, the key is not.
    let (code, secrets) = secrets_check_with(&setup, &[("CALLGATE_SECRET_SVC_TOKEN", TOKEN)]);
    assert_eq!(secrets["status"], "fail", "{secrets}");
    assert!(
        says(&secrets, "message", "callgate.journal-mac"),
        "{secrets}"
    );
    assert!(
        says(
            &secrets,
            "fix",
            r#"export CALLGATE_SECRET_CALLGATE_JOURNAL_MAC="$(head -c 32 /dev/urandom | base64)""#
        ),
        "{secrets}"
    );
    assert_eq!(code, Some(1));

    // `file`: the server's secret is in the file, the key is not.
    let file = setup.project.path().join("secrets.toml");
    std::fs::write(&file, format!("svc-token = {TOKEN:?}\n")).expect("write secrets");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    edit_config(
        &setup,
        "backend = \"env\"",
        &format!(
            "backend = \"file\"\nfile = {:?}",
            file.display().to_string()
        ),
    );
    let (code, secrets) = secrets_check_with(&setup, &[]);
    assert_eq!(secrets["status"], "fail", "{secrets}");
    assert!(
        says(&secrets, "message", "callgate.journal-mac"),
        "{secrets}"
    );
    assert!(
        says(&secrets, "fix", r#""callgate.journal-mac" = "<base64>""#),
        "{secrets}"
    );
    assert_eq!(code, Some(1));

    // With the key in the file, the check passes.
    let mut text = std::fs::read_to_string(&file).expect("read secrets");
    text.push_str(&format!("\"callgate.journal-mac\" = {MAC_KEY:?}\n"));
    std::fs::write(&file, text).expect("write secrets");
    let (code, secrets) = secrets_check_with(&setup, &[]);
    assert_eq!(secrets["status"], "ok", "{secrets}");
    assert_eq!(code, Some(0));
}

/// #179: the key is needed wherever redaction can apply, as `serve`
/// decides: `[journal] redact` needs it with no server secret too. A key
/// that is not 32 bytes of base64 fails, as `serve` would. With the
/// keychain, which `serve` can write, a missing key is `ok`: `serve`
/// creates it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_the_journal_key_is_checked_where_serve_needs_it() {
    let setup = Setup::new().await;
    setup.wired();
    let rule = "[[rule]]\nid      = \"reads\"\ntools   = [\"web.fetch\"]\nverdict = \"allow\"\n";

    // No server secret and nothing redacted: no key is needed.
    setup.config(&setup.web(), rule);
    let (_, secrets) = secrets_check_with(&setup, &[]);
    assert_eq!(secrets["status"], "ok", "{secrets}");

    // `redact` makes it needed.
    edit_config(
        &setup,
        "[journal]\n",
        "[journal]\nredact = [\"args.password\"]\n",
    );
    let (code, secrets) = secrets_check_with(&setup, &[]);
    assert_eq!(secrets["status"], "fail", "{secrets}");
    assert!(
        says(&secrets, "message", "callgate.journal-mac"),
        "{secrets}"
    );
    assert_eq!(code, Some(1));

    // A value that is not a key.
    let (_, secrets) = secrets_check_with(
        &setup,
        &[("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", "not-a-journal-key")],
    );
    assert_eq!(secrets["status"], "fail", "{secrets}");
    assert!(says(&secrets, "message", "32 bytes"), "{secrets}");

    // A good key.
    let (_, secrets) =
        secrets_check_with(&setup, &[("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY)]);
    assert_eq!(secrets["status"], "ok", "{secrets}");

    // The keychain (the mock, under this test's home) has no key yet.
    edit_config(&setup, "backend = \"env\"", "backend = \"keychain\"");
    let (_, secrets) = secrets_check_with(&setup, &[("CALLGATE_TEST_KEYCHAIN", "mock")]);
    assert_eq!(secrets["status"], "ok", "{secrets}");
    assert!(
        says(&secrets, "message", "callgate.journal-mac"),
        "{secrets}"
    );
}

/// Values a journal MAC key can hold that are not one: a 32-byte key
/// written as 64 hex characters (valid base64 of 48 bytes), and base64 of
/// 31 bytes. Either may still be a real key, so neither may be printed.
pub(crate) const NOT_JOURNAL_KEYS: [&str; 2] = [
    "JRNKEYCANARY0123456789abcdef0123456789abcdef0123456789abcdef0123",
    "SlJOS0VZQ0FOQVJZLWpvdXJuYWwta2V5LTMxYnl0ZQ==",
];

/// #179, review: doctor says what is wrong with a journal MAC key that is
/// not one, never what it holds, in text and in JSON.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_journal_key_that_is_not_a_key_is_never_printed() {
    let setup = Setup::new().await;
    setup.healthy();
    setup.wired();
    for wrong in NOT_JOURNAL_KEYS {
        for json in [false, true] {
            let mut args = vec!["doctor", "--timeout", "2s"];
            if json {
                args.push("--json");
            }
            let run = callgate_with_env(
                setup.project.path(),
                setup.home.path(),
                &[
                    ("CALLGATE_SECRET_SVC_TOKEN", TOKEN),
                    ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", wrong),
                ],
                &args,
            );
            let what = format!("{wrong} (--json: {json})");
            assert_eq!(run.code, Some(1), "{what}:\n{}\n{}", run.stdout, run.stderr);
            assert!(
                run.stdout.contains("32 bytes"),
                "{what}: does not say why:\n{}",
                run.stdout
            );
            for shown in [wrong, &wrong[..12]] {
                assert!(
                    !run.stdout.contains(shown) && !run.stderr.contains(shown),
                    "{what}: `{shown}` was printed:\n{}\n{}",
                    run.stdout,
                    run.stderr
                );
            }
            assert_secret_never_printed(&run);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_policy_lint_warnings_warn_and_an_unknown_preset_fails() {
    let setup = Setup::new().await;
    setup.wired();
    // An `allow` rule on `*` without `when`: a lint warning.
    setup.config(
        &setup.svc(),
        "[[rule]]\nid      = \"everything\"\ntools   = [\"*\"]\nverdict = \"allow\"\n",
    );
    let (run, checks) = setup.report(&[]);
    let policy = check(&checks, "policy");
    assert_eq!(policy["status"], "warn", "{policy}");
    assert!(
        policy.to_string().contains("everything"),
        "the rule is not named: {policy}"
    );
    assert_eq!(
        run.code,
        Some(0),
        "a warning alone is exit 0: {}",
        run.stderr
    );

    // A preset callgate does not know. `callgate check` refuses it (#149),
    // so the config check fails on it, and the checks that need a valid
    // config are skipped.
    setup.config(
        &setup.svc(),
        "[policy]\npresets = [\"no-such-preset\"]\n\n[[rule]]\nid      = \"reads\"\ntools   = [\"svc.ping\"]\nverdict = \"allow\"\n",
    );
    let (run, checks) = setup.report(&[]);
    let config = check(&checks, "config");
    assert_eq!(config["status"], "fail", "{config}");
    assert!(config.to_string().contains("no-such-preset"), "{config}");
    let policy = check(&checks, "policy");
    assert_eq!(policy["status"], "skip", "{policy}");
    assert_eq!(run.code, Some(1), "{}", run.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_client_not_wired_to_callgate_warns_with_the_init_command() {
    let setup = Setup::new().await;
    setup.healthy();
    // Claude Code still runs its own server; Cursor is wired.
    write_json(
        &setup.home.path().join(".claude.json"),
        &json!({"mcpServers": {"notes": {"command": "notes-mcp"}}}),
    );
    let wired = json!({"mcpServers": {"callgate": {
        "command": env!("CARGO_BIN_EXE_callgate"), "args": ["serve", "--stdio"]}}});
    write_json(&setup.home.path().join(".cursor/mcp.json"), &wired);
    let (_, checks) = setup.report(&[]);
    let wiring = check(&checks, "client_wiring");
    assert_eq!(wiring["status"], "warn", "{wiring}");
    assert!(
        wiring["fix"]
            .as_str()
            .is_some_and(|f| f.contains("callgate init")),
        "the fix is not `callgate init`: {wiring}"
    );
    assert!(
        wiring.to_string().contains("Claude Code"),
        "the client is not named: {wiring}"
    );
}

/// #178: `init` now wires a client to `serve --stdio --config <file>`. That
/// entry counts as wired, as the one an earlier `init` wrote still does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_an_entry_that_names_its_config_is_wired() {
    let setup = Setup::new().await;
    setup.healthy();
    let config = setup
        .project
        .path()
        .join("callgate.toml")
        .canonicalize()
        .expect("the config exists");
    let entry = json!({"mcpServers": {"callgate": {
        "command": env!("CARGO_BIN_EXE_callgate"),
        "args": ["serve", "--stdio", "--config", config.display().to_string()]}}});
    write_json(&setup.home.path().join(".claude.json"), &entry);
    write_json(&setup.home.path().join(".cursor/mcp.json"), &entry);

    let (run, checks) = setup.report(&[]);

    let wiring = check(&checks, "client_wiring");
    assert_eq!(wiring["status"], "ok", "{wiring}");
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
}

/// #189: Claude Code's entry names `--config <file>` (as `init` writes it
/// since #178), and Cursor's names the project's healthy config. Returns the
/// `client_wiring` check and the run.
fn wiring_with_claude_code_config(setup: &Setup, config: &Path) -> (Run, Value) {
    let healthy = setup
        .project
        .path()
        .join("callgate.toml")
        .canonicalize()
        .expect("the config exists");
    let entry = |path: &Path| {
        json!({"mcpServers": {"callgate": {
            "command": env!("CARGO_BIN_EXE_callgate"),
            "args": ["serve", "--stdio", "--config", path.display().to_string()]}}})
    };
    write_json(&setup.home.path().join(".claude.json"), &entry(config));
    write_json(
        &setup.home.path().join(".cursor/mcp.json"),
        &entry(&healthy),
    );
    let (run, checks) = setup.report(&[]);
    (run, check(&checks, "client_wiring").clone())
}

/// #189, criterion 1: the config Claude Code's entry names was moved or
/// deleted, so the `serve` it starts fails at once. `client_wiring` fails,
/// names the client and the path, and the fix is `callgate init` again or
/// restoring the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_client_entry_naming_a_missing_config_fails_wiring() {
    let setup = Setup::new().await;
    setup.healthy();
    let gone = setup
        .project
        .path()
        .canonicalize()
        .expect("project")
        .join("moved-away.toml");

    let (run, wiring) = wiring_with_claude_code_config(&setup, &gone);

    assert_eq!(wiring["status"], "fail", "{wiring}");
    let message = wiring["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("Claude Code") && message.contains("moved-away.toml"),
        "the message does not name the client and the missing file: {wiring}"
    );
    let fix = wiring["fix"].as_str().unwrap_or_default();
    assert!(
        fix.contains("callgate init") && fix.to_lowercase().contains("restore"),
        "the fix is not `callgate init` again or restoring the file: {wiring}"
    );
    assert_eq!(run.code, Some(1), "a failing check exits 1: {}", run.stderr);
}

/// #189, criterion 2: the file exists but `callgate check` refuses it, so
/// the `serve` it starts fails at once too. `client_wiring` fails, naming
/// the client, the path and the first error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_client_entry_naming_an_invalid_config_fails_wiring() {
    let setup = Setup::new().await;
    setup.healthy();
    let broken = setup
        .project
        .path()
        .canonicalize()
        .expect("project")
        .join("broken.toml");
    callgate_testkit::home::write_config(
        &broken,
        "version = 1\n\n[server.a]\ncommand = \"a\"\nfirst_bad_key = 1\n",
    );

    let (run, wiring) = wiring_with_claude_code_config(&setup, &broken);

    assert_eq!(wiring["status"], "fail", "{wiring}");
    let message = wiring["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("Claude Code")
            && message.contains("broken.toml")
            && message.contains("first_bad_key"),
        "the message does not name the client, the file and its first error: {wiring}"
    );
    assert_eq!(run.code, Some(1), "a failing check exits 1: {}", run.stderr);
}

/// The review of #192: Claude Code, checked first, names a missing config
/// (`fail`), and Cursor still runs a server itself (`warn`). The check is
/// `fail`, the worse of the two, and it reports and fixes both clients.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_failing_client_is_not_hidden_by_a_warning_one() {
    let setup = Setup::new().await;
    setup.healthy();
    let gone = setup
        .project
        .path()
        .canonicalize()
        .expect("project")
        .join("moved-away.toml");
    write_json(
        &setup.home.path().join(".claude.json"),
        &json!({"mcpServers": {"callgate": {
            "command": env!("CARGO_BIN_EXE_callgate"),
            "args": ["serve", "--stdio", "--config", gone.display().to_string()]}}}),
    );
    write_json(
        &setup.home.path().join(".cursor/mcp.json"),
        &json!({"mcpServers": {"notes": {"command": "notes-mcp"}}}),
    );

    let (run, checks) = setup.report(&[]);

    let wiring = check(&checks, "client_wiring");
    assert_eq!(wiring["status"], "fail", "{wiring}");
    let message = wiring["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("moved-away.toml") && message.contains("notes"),
        "the message does not report both clients: {wiring}"
    );
    let fix = wiring["fix"].as_str().unwrap_or_default();
    assert!(
        fix.contains("--client cursor"),
        "the fix does not wire Cursor: {wiring}"
    );
    assert_eq!(run.code, Some(1), "a failing check exits 1: {}", run.stderr);
}

/// Claude Code's and Cursor's callgate entries, each naming `--config`
/// with the text given, as written; then `doctor --json`.
fn wiring_with_config_args(setup: &Setup, claude_code: &str, cursor: &str) -> (Run, Value) {
    let entry = |config: &str| {
        json!({"mcpServers": {"callgate": {
            "command": env!("CARGO_BIN_EXE_callgate"),
            "args": ["serve", "--stdio", "--config", config]}}})
    };
    write_json(&setup.home.path().join(".claude.json"), &entry(claude_code));
    write_json(&setup.home.path().join(".cursor/mcp.json"), &entry(cursor));
    let (run, checks) = setup.report(&[]);
    (run, check(&checks, "client_wiring").clone())
}

/// #194, criteria 1 to 3: a hand-edited entry whose `--config` is relative
/// depends on the directory the client starts `serve` in, which `doctor`
/// cannot know. `client_wiring` warns, naming the client, its file and the
/// path, and says the path is relative; the fix is `init --undo`, then
/// `init --client <c> --config <absolute path>`. `doctor` does not load the
/// file: whether it exists under `doctor`'s own working directory, and
/// whether it loads, makes no difference. `~` counts as relative: no shell
/// expands a client's arguments.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_relative_config_in_a_client_entry_warns() {
    let setup = Setup::new().await;
    setup.healthy();
    let project = setup.project.path().canonicalize().expect("project");
    // Under doctor's working directory (the project): one that loads, and
    // one that `callgate check` refuses.
    callgate_testkit::home::write_config(
        &project.join("broken.toml"),
        "version = 1\n\n[server.a]\ncommand = \"a\"\nfirst_bad_key = 1\n",
    );
    let healthy = project.join("callgate.toml");
    let mut wrong = Vec::new();
    for (what, relative) in [
        ("a file that loads", "callgate.toml"),
        ("the same, with `./`", "./callgate.toml"),
        ("a file `check` refuses", "broken.toml"),
        ("no file", "nowhere/callgate.toml"),
        ("a path up the tree", "../callgate.toml"),
        ("a path with `~`", "~/callgate.toml"),
    ] {
        let (run, wiring) =
            wiring_with_config_args(&setup, relative, &healthy.display().to_string());
        let message = wiring["message"].as_str().unwrap_or_default();
        let fix = wiring["fix"].as_str().unwrap_or_default();
        if wiring["status"] != "warn" {
            wrong.push(format!("{what} ({relative}): not `warn`: {wiring}"));
        }
        if !(message.contains("Claude Code")
            && message.contains(".claude.json")
            && message.contains(relative)
            && message.contains("relative"))
        {
            wrong.push(format!(
                "{what} ({relative}): the message does not name the client, its file and \
                 the path, and say the path is relative: {wiring}"
            ));
        }
        // Criterion 2: nothing about the file itself.
        if message.contains("first_bad_key") || message.contains("does not exist") {
            wrong.push(format!(
                "{what} ({relative}): the file was judged from doctor's directory: {wiring}"
            ));
        }
        if !(fix.contains("callgate init --undo")
            && fix.contains("callgate init --client claude-code --config"))
        {
            wrong.push(format!(
                "{what} ({relative}): the fix is not `callgate init --undo`, then \
                 `callgate init --client claude-code --config <absolute path>`: {wiring}"
            ));
        }
        if run.code != Some(0) {
            wrong.push(format!(
                "{what} ({relative}): a warning exits {:?}, not 0: {}",
                run.code, run.stdout
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// #194, criterion 4: Claude Code, checked first, names a missing absolute
/// config (`fail`, as #189), and Cursor a relative one (`warn`). The check
/// is `fail`, and it reports both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_failing_client_is_not_hidden_by_a_relative_config_warning() {
    let setup = Setup::new().await;
    setup.healthy();
    let gone = setup
        .project
        .path()
        .canonicalize()
        .expect("project")
        .join("moved-away.toml");

    let (run, wiring) =
        wiring_with_config_args(&setup, &gone.display().to_string(), "callgate.toml");

    assert_eq!(wiring["status"], "fail", "{wiring}");
    let message = wiring["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("moved-away.toml") && message.contains("Cursor"),
        "the message does not report both clients: {wiring}"
    );
    assert!(
        wiring["fix"]
            .as_str()
            .is_some_and(|fix| fix.contains("--client cursor")),
        "the fix does not rewire Cursor: {wiring}"
    );
    assert_eq!(run.code, Some(1), "a failing check exits 1: {}", run.stderr);
}

/// The review of #195: Claude Code's file holds a callgate entry whose
/// `--config` is relative (`warn`) or missing (`fail`), and a server it
/// still runs itself (`warn`). One problem does not hide the other: the
/// check reports both, with both fixes, at the worse status.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_client_reports_its_config_and_its_own_servers_together() {
    let setup = Setup::new().await;
    setup.healthy();
    let project = setup.project.path().canonicalize().expect("project");
    let healthy = project.join("callgate.toml").display().to_string();
    let missing = project.join("moved-away.toml").display().to_string();
    let mut wrong = Vec::new();
    // `(case, --config, what the message shows of it, status, exit)`.
    for (what, config, shown, status, exit) in [
        (
            "a relative config",
            "callgate.toml",
            "callgate.toml",
            "warn",
            0,
        ),
        (
            "a missing config",
            missing.as_str(),
            "moved-away.toml",
            "fail",
            1,
        ),
    ] {
        let entry = |config: &str| {
            json!({"command": env!("CARGO_BIN_EXE_callgate"),
                   "args": ["serve", "--stdio", "--config", config]})
        };
        write_json(
            &setup.home.path().join(".claude.json"),
            &json!({"mcpServers": {"callgate": entry(config),
                                   "notes": {"command": "notes-mcp"}}}),
        );
        write_json(
            &setup.home.path().join(".cursor/mcp.json"),
            &json!({"mcpServers": {"callgate": entry(&healthy)}}),
        );
        let (run, checks) = setup.report(&[]);
        let wiring = check(&checks, "client_wiring");
        let message = wiring["message"].as_str().unwrap_or_default();
        let fix = wiring["fix"].as_str().unwrap_or_default();
        if wiring["status"] != status {
            wrong.push(format!("{what}: not `{status}`: {wiring}"));
        }
        if !(message.contains(shown) && message.contains("notes")) {
            wrong.push(format!(
                "{what}: the message does not report both the config and `notes`: {wiring}"
            ));
        }
        if !(fix.contains("callgate init --undo") && fix.contains("to import them")) {
            wrong.push(format!(
                "{what}: the fix does not give both the config's fix and the import: {wiring}"
            ));
        }
        if run.code != Some(exit) {
            wrong.push(format!("{what}: exit {:?}, not {exit}", run.code));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn dx_005_the_timeout_is_1s_to_60s() {
    let dir = tempfile::tempdir().expect("dir");
    // The bounds themselves are accepted: whatever the checks find, it is
    // not a usage error.
    for timeout in ["1s", "60s"] {
        let run = callgate_with_env(
            dir.path(),
            dir.path(),
            &[],
            &["doctor", "--timeout", timeout],
        );
        assert!(
            matches!(run.code, Some(0 | 1)),
            "--timeout {timeout} is refused: exit {:?}: {}",
            run.code,
            run.stderr
        );
    }
    for timeout in ["0s", "61s", "500ms", "soon", "-1s"] {
        let run = callgate_with_env(
            dir.path(),
            dir.path(),
            &[],
            &["doctor", "--timeout", timeout],
        );
        assert_eq!(run.code, Some(2), "--timeout {timeout}: {}", run.stderr);
        assert!(
            run.stderr.contains("timeout"),
            "--timeout {timeout}: the error does not name the flag: {}",
            run.stderr
        );
    }
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_macos_warns_that_other_processes_environments_can_be_read() {
    // #111: Seatbelt does not mediate `KERN_PROCARGS2`, so the sandbox
    // check warns and recommends the keychain backend over `env`.
    let setup = Setup::new().await;
    setup.healthy();
    setup.wired();
    let (_, checks) = setup.report(&[]);
    let sandbox = check(&checks, "sandbox");
    assert_eq!(sandbox["status"], "warn", "{sandbox}");
    assert!(
        sandbox["fix"]
            .as_str()
            .is_some_and(|f| f.contains("keychain")),
        "{sandbox}"
    );
}

// --- design review on #133 -----------------------------------------------------------

/// A character a terminal must not get raw from untrusted text: a control
/// character other than newline (C0, DEL, C1), or a bidi, zero-width or other
/// invisible format character (callgate-catalog's `is_invisible` set).
fn unsafe_char(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(
            u32::from(c),
            0x00AD | 0x061C | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x2064
                | 0x2066..=0x206F | 0xFEFF
        )
}

/// The unsafe characters in `text`, as `U+XXXX`.
fn raw_chars(text: &str) -> Vec<String> {
    text.chars()
        .filter(|c| unsafe_char(*c))
        .map(|c| format!("U+{:04X}", u32::from(c)))
        .collect()
}

/// Untrusted text: an OSC title, SGR, a carriage return, a bidi override,
/// a zero-width space, a line separator, C1's CSI and DEL.
const HOSTILE: &str =
    "\u{1b}]0;owned\u{7}\u{1b}[31mRED\r\u{202e}FORGED\u{200b}\u{2028}\u{9b}2J\u{7f}";

#[cfg(unix)]
fn executable(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).expect("write script");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_probe_that_gets_through_fails_the_sandbox_check() {
    // A worker whose sandbox lets every probe through (the testkit's fake
    // worker, mode `allowed-probes`): the sandbox check fails, naming the
    // probe, whatever else is fine.
    let setup = Setup::new().await;
    setup.healthy();
    setup.wired();
    let worker = callgate_testkit::fake_worker::install("allowed-probes", setup.project.path());
    let (run, checks) = setup.report(&[("CALLGATE_WORKER", &worker.display().to_string())]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    let sandbox = check(&checks, "sandbox");
    assert_eq!(sandbox["status"], "fail", "{sandbox}");
    assert!(
        sandbox["message"]
            .as_str()
            .is_some_and(|m| m.contains("allowed")),
        "the probe that got through is not named: {sandbox}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_every_server_is_checked_at_once() {
    // Five servers that never answer, `--timeout 1s`: checked together,
    // doctor is done in well under five seconds; one at a time it would take
    // at least five.
    let setup = Setup::new().await;
    let servers: String = (1..=5)
        .map(|n| format!("[server.mute{n}]\ncommand = \"sleep\"\nargs = [\"30\"]\n\n"))
        .collect();
    setup.config(&servers, "");
    setup.wired();
    let started = Instant::now();
    let run = setup.doctor(&["--json", "--timeout", "1s"], &[]);
    let took = started.elapsed();
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(
        took < Duration::from_secs(5),
        "doctor took {took:?} for 5 servers at --timeout 1s"
    );
    let document: Value = serde_json::from_str(&run.stdout).expect("JSON");
    let servers = document["checks"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["name"] == "servers"))
        .expect("the servers check")
        .to_string();
    for n in 1..=5 {
        assert!(
            servers.contains(&format!("mute{n}")),
            "mute{n} is not reported: {servers}"
        );
    }
}

/// A stdio MCP server as a shell script: it refuses `server/discover`,
/// answers `initialize`, then answers any other request with an error
/// whose message is `message`: the inside of a JSON string, in which the
/// shell expands `$VARIABLES`. Each request is answered with its own id, as
/// a JSON-RPC server must: callgate may probe more than once before
/// `initialize` (#295).
#[cfg(unix)]
fn error_server(path: &Path, message: &str) {
    let answer = format!(
        r#"    *) printf '%s\n' "{{\"jsonrpc\":\"2.0\",\"id\":$id,\"error\":{{\"code\":-32001,\"message\":\"{message}\"}}}}" ;;"#
    );
    let script = [
        "#!/bin/sh",
        "while read -r line; do",
        r#"  id=$(printf '%s' "$line" | sed -nE 's/^\{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')"#,
        r#"  method=$(printf '%s' "$line" | sed -nE 's/.*"method":"([^"]*)".*/\1/p')"#,
        r#"  [ -z "$id" ] && continue"#,
        r#"  case "$method" in"#,
        r#"    server/discover) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}" ;;"#,
        r#"    initialize) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"echo\",\"version\":\"1\"}}}" ;;"#,
        &answer,
        "  esac",
        "done",
        "",
    ]
    .join("\n");
    executable(path, &script);
}

/// [`error_server`] whose error quotes its credential (`$TOK`) among
/// hostile characters.
#[cfg(unix)]
fn echo_server(path: &Path) {
    let hostile = serde_json::to_string(&format!("bad token $TOK {HOSTILE}")).expect("json");
    // `$TOK` is expanded by the shell inside the double-quoted JSON.
    error_server(path, &hostile.replace('"', ""));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_server_error_is_redacted_and_escaped() {
    // Design review on #133, item 1 and 2: the server quotes the credential
    // doctor gave it, among hostile characters. Text and `--json` show the
    // error, redacted and escaped.
    let setup = Setup::new().await;
    let server = setup.project.path().join("echo-server.sh");
    echo_server(&server);
    setup.config(
        &format!(
            "[server.echo]\ncommand = {:?}\nenv = {{ TOK = \"secret:echo-token\" }}\n",
            server.display().to_string()
        ),
        "",
    );
    setup.wired();
    let mut problems = Vec::new();
    for json in [false, true] {
        let mut args = vec!["--timeout", "3s", "--color", "never"];
        if json {
            args.push("--json");
        }
        let run = setup.doctor(&args, &[("CALLGATE_SECRET_ECHO_TOKEN", TOKEN)]);
        let what = if json { "doctor --json" } else { "doctor" };
        assert_eq!(run.code, Some(1), "{what}: {}\n{}", run.stdout, run.stderr);
        assert!(
            run.stdout.contains("bad token"),
            "{what}: the error is not shown:\n{}",
            run.stdout
        );
        if run.stdout.contains(TOKEN) || run.stderr.contains(TOKEN) {
            problems.push(format!("{what}: the secret's value is printed"));
        }
        if !run.stdout.contains("[REDACTED:echo-token]") {
            problems.push(format!("{what}: no redaction marker"));
        }
        for (stream, text) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
            let raw = raw_chars(text);
            if !raw.is_empty() {
                problems.push(format!("{what} ({stream}): raw {raw:?}"));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_client_server_names_and_config_diagnostics_are_escaped() {
    // Design review on #133, item 2: a project-local `.mcp.json` (a cloned
    // repository controls it) names a server with hostile characters, and a
    // config quotes a hostile key. Neither reaches the terminal raw.
    let setup = Setup::new().await;
    write_json(
        &setup.project.path().join(".mcp.json"),
        &json!({"mcpServers": {format!("evil{HOSTILE}"): {"command": "x"}}}),
    );
    let key = toml_basic(&format!("k{HOSTILE}"));
    callgate_testkit::home::write_config(
        &setup.project.path().join("callgate.toml"),
        &format!("version = 1\n\n[server.a]\ncommand = \"a\"\n{key} = 1\n"),
    );
    let mut problems = Vec::new();
    for args in [vec!["--timeout", "2s"], vec!["--timeout", "2s", "--json"]] {
        let run = setup.doctor(&args, &[]);
        for (stream, text) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
            let raw = raw_chars(text);
            if !raw.is_empty() {
                problems.push(format!("doctor {} ({stream}): raw {raw:?}", args.join(" ")));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_failing_doctor_json_has_an_error_document() {
    // Decision on #108 (DX-001), design review on #133 item 4: a failing
    // `doctor --json` adds `{"error": {"code": "checks_failed", "message"}}`
    // next to `checks`, the message naming the failed checks. A run with
    // only warnings has no error document.
    let setup = Setup::new().await;
    setup.wired();
    let (run, checks) = setup.report(&[]);
    assert_eq!(run.code, Some(1));
    let document: Value = serde_json::from_str(&run.stdout).expect("JSON");
    assert_eq!(document["error"]["code"], "checks_failed", "{document}");
    let message = document["error"]["message"].as_str().unwrap_or_default();
    for check in &checks {
        if check["status"] == "fail" {
            let name = check["name"].as_str().expect("a name");
            assert!(
                message.contains(name),
                "{name} failed but is not named: {message}"
            );
        }
    }
    assert!(
        document["checks"].is_array(),
        "`checks` is gone: {document}"
    );

    // Only a warning: an `allow` rule on `*` without `when`.
    setup.config(
        &setup.svc(),
        "[[rule]]\nid      = \"everything\"\ntools   = [\"*\"]\nverdict = \"allow\"\n",
    );
    let (run, _) = setup.report(&[]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let document: Value = serde_json::from_str(&run.stdout).expect("JSON");
    assert!(
        document.get("error").is_none(),
        "an error document with only warnings: {document}"
    );
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_macos_does_not_recommend_the_keychain_when_it_is_in_use() {
    // Design review on #133: the macOS warning recommends moving secrets to
    // the keychain; a config already on the keychain gets no such fix.
    let setup = Setup::new().await;
    callgate_testkit::home::write_config(
        &setup.project.path().join("callgate.toml"),
        "version = 1\n\n[secrets]\nbackend = \"keychain\"\n",
    );
    setup.wired();
    let (_, checks) = setup.report(&[("CALLGATE_TEST_KEYCHAIN", "mock")]);
    let sandbox = check(&checks, "sandbox");
    assert!(
        !sandbox["fix"]
            .as_str()
            .unwrap_or_default()
            .contains("keychain"),
        "the keychain is recommended to a config that uses it: {sandbox}"
    );
}

/// `text` as a TOML basic string, every control or non-ASCII character as
/// `\uXXXX`, so the TOML parses and the value holds the characters.
fn toml_basic(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_ascii() && !c.is_control() => out.push(c),
            c => out.push_str(&format!("\\u{:04X}", u32::from(c))),
        }
    }
    out.push('"');
    out
}

/// The prefixes of `secret` of 8 characters or more that `text` holds.
fn partial_secrets(text: &str, secret: &str) -> Vec<String> {
    (8..=secret.len())
        .map(|n| &secret[..n])
        .filter(|prefix| text.contains(prefix))
        .map(str::to_owned)
        .collect()
}

/// A 36-character credential the 500-character cut of a server's message
/// splits after 19 characters.
const STRADDLE: &str = "tok-CANARY-straddle-0123456789abcdef";

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_secret_the_message_cut_splits_is_not_printed() {
    // Re-verification on #133, item 1: callgate-mcp cuts a server's message
    // to 500 characters before doctor redacts it, and the redactor matches
    // whole values. 480 zeros and a space come before the credential, so
    // the cut keeps 19 of its 36 characters. No part of it is printed.
    assert_eq!(STRADDLE.len(), 36);
    let setup = Setup::new().await;
    let server = setup.project.path().join("straddle-server.sh");
    error_server(&server, &format!("{} $TOK", "0".repeat(480)));
    setup.config(
        &format!(
            "[server.echo]\ncommand = {:?}\nenv = {{ TOK = \"secret:echo-token\" }}\n",
            server.display().to_string()
        ),
        "",
    );
    for json in [false, true] {
        let mut args = vec!["--timeout", "3s", "--color", "never"];
        if json {
            args.push("--json");
        }
        let run = setup.doctor(&args, &[("CALLGATE_SECRET_ECHO_TOKEN", STRADDLE)]);
        let what = if json { "doctor --json" } else { "doctor" };
        assert_eq!(run.code, Some(1), "{what}: {}\n{}", run.stdout, run.stderr);
        assert!(
            run.stdout.contains("00000"),
            "{what}: the error is not shown:\n{}",
            run.stdout
        );
        let found = partial_secrets(&format!("{}{}", run.stdout, run.stderr), STRADDLE);
        assert!(
            found.is_empty(),
            "{what} prints part of the secret: {found:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_server_that_echoes_another_servers_secret_is_redacted() {
    // Re-verification on #133: server `aaa` quotes the credential doctor
    // gives server `zzz`. Every secret any server is started with is
    // redacted from every server's answer (doctor reads them all first).
    const OTHER: &str = "tok-CANARY-other-server-77c1";
    let setup = Setup::new().await;
    let server = setup.project.path().join("aaa-server.sh");
    error_server(&server, &format!("I was told {OTHER}"));
    let args: Vec<String> = setup
        .stdio
        .args()
        .iter()
        .map(|a| format!("{a:?}"))
        .collect();
    setup.config(
        &format!(
            "[server.aaa]\ncommand = {:?}\n\n[server.zzz]\ncommand = {:?}\nargs    = [{}]\nenv     = {{ ZZZ_TOKEN = \"secret:zzz-token\" }}\n",
            server.display().to_string(),
            setup.stdio.program().display().to_string(),
            args.join(", ")
        ),
        "",
    );
    for json in [false, true] {
        let mut args = vec!["--timeout", "3s", "--color", "never"];
        if json {
            args.push("--json");
        }
        let run = setup.doctor(&args, &[("CALLGATE_SECRET_ZZZ_TOKEN", OTHER)]);
        let what = if json { "doctor --json" } else { "doctor" };
        assert_eq!(run.code, Some(1), "{what}: {}\n{}", run.stdout, run.stderr);
        assert!(
            run.stdout.contains("I was told"),
            "{what}: aaa's error is not shown:\n{}",
            run.stdout
        );
        let found = partial_secrets(&format!("{}{}", run.stdout, run.stderr), OTHER);
        assert!(found.is_empty(), "{what} prints zzz's secret: {found:?}");
        assert!(
            run.stdout.contains("[REDACTED:zzz-token]"),
            "{what}: no redaction marker for zzz's secret:\n{}",
            run.stdout
        );
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_secrets_backend_that_hangs_stops_at_the_timeout() {
    // Re-verification on #133: a backend that never answers (a keychain
    // waiting on a prompt) must not hang doctor past `--timeout`. The mock
    // keychain reads its file on every read; a FIFO with no writer never
    // opens.
    let setup = Setup::new().await;
    let journal = format!(
        "sqlite:{}",
        setup.project.path().join("journal.db").display()
    );
    callgate_testkit::home::write_config(
        &setup.project.path().join("callgate.toml"),
        &format!(
            "version = 1\n\n[secrets]\nbackend = \"keychain\"\n\n[journal]\nstore = {journal:?}\n\n{}",
            setup.svc()
        ),
    );
    // The mock keychain's file in the user data directory: XDG's on Linux,
    // Application Support on macOS.
    for data in [".local/share", "Library/Application Support"] {
        let dir = setup.home.path().join(data).join("callgate");
        std::fs::create_dir_all(&dir).expect("data dir");
        let made = std::process::Command::new("mkfifo")
            .arg(dir.join("test-keychain"))
            .status()
            .expect("mkfifo");
        assert!(made.success(), "mkfifo");
    }
    let started = Instant::now();
    let run = crate::support::run_with_env(
        std::process::Command::new(env!("CARGO_BIN_EXE_callgate")).args([
            "doctor",
            "--json",
            "--timeout",
            "1s",
        ]),
        setup.project.path(),
        setup.home.path(),
        &[("CALLGATE_TEST_KEYCHAIN", "mock")],
        Duration::from_secs(30),
    );
    let took = started.elapsed();
    assert!(
        run.code.is_some(),
        "doctor hung on a secrets backend that never answers (killed after {took:?})"
    );
    assert!(
        took < Duration::from_secs(10),
        "doctor took {took:?} with --timeout 1s"
    );
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    let document: Value = serde_json::from_str(&run.stdout).expect("one JSON document");
    let checks = document["checks"].as_array().expect("checks").clone();
    assert_eq!(check(&checks, "secrets")["status"], "fail", "{document}");
    assert_eq!(check(&checks, "servers")["status"], "fail", "{document}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_newline_in_a_server_error_forges_no_check_line() {
    // Re-verification on #133, item 3: a message shown on one line escapes
    // `\n` too (`escape::line`). The error `bad\nok    FORGED …` would
    // otherwise print a forged `ok` line, in text and with `--quiet`.
    let setup = Setup::new().await;
    let server = setup.project.path().join("newline-server.sh");
    error_server(&server, "bad\\nok    FORGED         all probes refused");
    setup.config(
        &format!(
            "[server.echo]\ncommand = {:?}\n",
            server.display().to_string()
        ),
        "",
    );
    for args in [
        vec!["--timeout", "3s", "--color", "never"],
        vec!["--timeout", "3s", "--color", "never", "--quiet"],
    ] {
        let run = setup.doctor(&args, &[]);
        let what = format!("doctor {}", args.join(" "));
        assert_eq!(run.code, Some(1), "{what}: {}\n{}", run.stdout, run.stderr);
        let all = format!("{}{}", run.stdout, run.stderr);
        assert!(
            all.contains("FORGED"),
            "{what}: the error is not shown:\n{all}"
        );
        for line in all.lines() {
            assert!(
                !(line.contains("FORGED") && !line.contains("bad")),
                "{what}: a newline in the server's error forged the line {line:?}:\n{all}"
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_each_keychain_secret_is_read_once() {
    // Re-verification on #133, item 4: on macOS each read of a keychain item
    // by a binary the item does not trust can prompt, so doctor reads each
    // secret once, however many servers name it and whichever checks need
    // it. Two servers share `svc-token`, one also has `other-token`, and
    // `serve` needs the journal MAC key, which doctor checks too (#179):
    // three reads. The mock keychain reads its file on every read; here the
    // file is a FIFO, and a writer counts how often it is opened.
    use std::io::Write as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const OTHER: &str = "tok-CANARY-other-read-once-3d9";
    let setup = Setup::new().await;
    let journal = format!(
        "sqlite:{}",
        setup.project.path().join("journal.db").display()
    );
    let args: Vec<String> = setup
        .stdio
        .args()
        .iter()
        .map(|a| format!("{a:?}"))
        .collect();
    let program = setup.stdio.program().display().to_string();
    callgate_testkit::home::write_config(
        &setup.project.path().join("callgate.toml"),
        &format!(
            "version = 1\n\n[secrets]\nbackend = \"keychain\"\n\n[journal]\nstore = {journal:?}\n\n\
             [server.svc]\ncommand = {program:?}\nargs = [{args}]\nenv = {{ SVC_TOKEN = \"secret:svc-token\", OTHER = \"secret:other-token\" }}\n\n\
             [server.svc2]\ncommand = {program:?}\nargs = [{args}]\nenv = {{ SVC_TOKEN = \"secret:svc-token\" }}\n",
            args = args.join(", ")
        ),
    );
    let hex = |value: &str| {
        value
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let content = format!(
        "callgate/svc-token\t{}\ncallgate/other-token\t{}\n",
        hex(TOKEN),
        hex(OTHER)
    );
    // The user data directory: Application Support on macOS, XDG's
    // elsewhere.
    let data = if cfg!(target_os = "macos") {
        "Library/Application Support"
    } else {
        ".local/share"
    };
    let dir = setup.home.path().join(data).join("callgate");
    std::fs::create_dir_all(&dir).expect("data dir");
    let fifo = dir.join("test-keychain");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(made.success(), "mkfifo");
    let reads = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let (fifo, reads, stop) = (fifo.clone(), reads.clone(), stop.clone());
        std::thread::spawn(move || {
            loop {
                // Blocks until a reader opens the FIFO: one read.
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&fifo)
                    .expect("open the FIFO to write");
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let _ = file.write_all(content.as_bytes());
                drop(file);
                reads.fetch_add(1, Ordering::SeqCst);
                // The reader closes the FIFO once it has read to the end,
                // in microseconds. Opening again before that would pair with
                // the same reader and count it twice; a next reader just
                // waits. (Any probe of whether a reader is still there, such
                // as a non-blocking open, would wake the next reader with
                // nothing to read.)
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    };
    let run = crate::support::run_with_env(
        std::process::Command::new(env!("CARGO_BIN_EXE_callgate")).args([
            "doctor",
            "--json",
            "--timeout",
            "5s",
        ]),
        setup.project.path(),
        setup.home.path(),
        &[("CALLGATE_TEST_KEYCHAIN", "mock")],
        Duration::from_secs(60),
    );
    // Release the writer: it is waiting for the next reader.
    stop.store(true, Ordering::SeqCst);
    drop(std::fs::File::open(&fifo).expect("open the FIFO to read"));
    writer.join().expect("the writer");

    let document: Value = serde_json::from_str(&run.stdout).unwrap_or_else(|e| {
        panic!(
            "not one JSON document ({e}):\n{}\n{}",
            run.stdout, run.stderr
        )
    });
    let checks = document["checks"].as_array().expect("checks").clone();
    assert_eq!(check(&checks, "servers")["status"], "ok", "{document}");
    assert_eq!(check(&checks, "secrets")["status"], "ok", "{document}");
    assert!(!run.stdout.contains(TOKEN) && !run.stdout.contains(OTHER));
    assert_eq!(
        reads.load(Ordering::SeqCst),
        3,
        "doctor read the keychain {} times for 2 secrets and the journal MAC key",
        reads.load(Ordering::SeqCst)
    );
}

// --- #346: a wildcard label entry that makes writes count as reads --------------------------

/// A server `crm` with `tools`, each `(name, readOnlyHint)`; `None` leaves
/// the hint out.
fn crm(tools: &[(&str, Option<bool>)]) -> StdioMock {
    let listed: Vec<Value> = tools
        .iter()
        .map(|(name, read_only)| {
            let mut tool = json!({"name": name, "description": format!("The {name} tool."),
                                  "inputSchema": {"type": "object"}});
            if let Some(read_only) = read_only {
                tool["annotations"] = json!({"readOnlyHint": read_only});
            }
            tool
        })
        .collect();
    StdioMock::new(
        &Scenario::from_json(&json!({"name": "crm", "tools": listed}).to_string()).expect("crm"),
    )
}

/// `doctor --json`'s checks for a config serving `server` with `labels`.
fn doctor_with(setup: &Setup, server: &StdioMock, labels: &str) -> Vec<Value> {
    let args: Vec<String> = server.args().iter().map(|a| format!("{a:?}")).collect();
    let state = setup.project.path().join("state");
    std::fs::create_dir_all(&state).expect("the journal's directory");
    // callgate's own journal directory is the user's alone, or every
    // command that opens the store refuses it (#299), as in `config_at`.
    #[cfg(unix)]
    std::fs::set_permissions(
        &state,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .expect("chmod 700");
    let config = format!(
        "version = 1\n\n[secrets]\nbackend = \"env\"\n\n[journal]\nstore = {:?}\n\n\
         [server.crm]\ncommand = {:?}\nargs    = [{}]\n\n{labels}\n\
         [[rule]]\nid      = \"all\"\nverdict = \"allow\"\n",
        format!("sqlite:{}", state.join("journal.db").display()),
        server.program().display().to_string(),
        args.join(", "),
    );
    callgate_testkit::home::write_config_with(
        &setup.project.path().join("callgate.toml"),
        &config,
        &[("crm", server)],
    );
    setup.report(&[]).1
}

/// The policy check's `wildcard_reads`, as `doctor --json` lists them: the
/// fields the architect's ruling of 03:51 on #346 names, as they landed.
fn wildcard_reads(checks: &[Value]) -> Value {
    checks
        .iter()
        .find(|check| check["name"] == "policy")
        .map(|check| check["details"]["wildcard_reads"].clone())
        .unwrap_or_else(|| panic!("no policy check: {checks:#?}"))
}

/// The checks that warn and name `pattern`.
fn warnings_naming<'a>(checks: &'a [Value], pattern: &str) -> Vec<&'a Value> {
    checks
        .iter()
        .filter(|check| check["status"] == "warn" && check.to_string().contains(pattern))
        .collect()
}

const CRM: [(&str, Option<bool>); 3] = [
    ("delete_customer", None),
    ("email_customer", Some(false)),
    ("list_customers", Some(true)),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_doctor_warns_when_a_wildcard_entry_makes_writes_reads() {
    // `crm.*` with only `private`: every `crm` tool counts as a read. The
    // server does not mark two of them read-only (one says nothing, one
    // says false), so `doctor` warns once, naming those two and not the
    // read-only one, with the way out.
    let setup = Setup::new().await;
    setup.wired();
    let server = crm(&CRM);
    let checks = doctor_with(
        &setup,
        &server,
        "[[label]]\ntools = [\"crm.*\"]\nadd   = [\"private\"]\n",
    );
    let warned = warnings_naming(&checks, "crm.*");
    assert_eq!(warned.len(), 1, "one warning for the entry: {checks:#?}");
    let warning = warned[0].to_string();
    for named in ["crm.delete_customer", "crm.email_customer"] {
        assert!(warning.contains(named), "{named} is not named: {warning}");
    }
    assert!(
        !warning.contains("crm.list_customers"),
        "a read-only tool is named: {warning}"
    );
    assert!(
        warning.contains("when"),
        "the way out is not given: {warning}"
    );
    // `--json`: the three tools the entry covers, the two unmarked, named.
    assert_eq!(
        wildcard_reads(&checks),
        json!([{
            "pattern": "crm.*",
            "count": 3,
            "unmarked": 2,
            "tools": ["crm.delete_customer", "crm.email_customer"],
        }]),
        "{checks:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_doctor_warns_once_for_each_wildcard_entry() {
    let setup = Setup::new().await;
    setup.wired();
    let server = crm(&CRM);
    let checks = doctor_with(
        &setup,
        &server,
        "[[label]]\ntools = [\"crm.*\"]\nadd   = [\"private\"]\n\n\
         [[label]]\ntools = [\"crm.email_*\"]\nadd   = [\"untrusted\"]\n",
    );
    assert_eq!(warnings_naming(&checks, "crm.*").len(), 1, "{checks:#?}");
    let both: Vec<&Value> = checks
        .iter()
        .filter(|c| c.to_string().contains("crm.*") && c.to_string().contains("crm.email_*"))
        .collect();
    assert_eq!(both.len(), 1, "each entry is warned of: {checks:#?}");
    // A tool the more specific entry labels is that entry's, as `serve`
    // resolves it: `crm.*` covers the other two, one of them unmarked.
    assert_eq!(
        wildcard_reads(&checks),
        json!([
            {
                "pattern": "crm.*",
                "count": 2,
                "unmarked": 1,
                "tools": ["crm.delete_customer"],
            },
            {
                "pattern": "crm.email_*",
                "count": 1,
                "unmarked": 1,
                "tools": ["crm.email_customer"],
            },
        ]),
        "{checks:#?}"
    );
}

#[rstest::rstest]
#[case::an_exact_name("[[label]]\ntools = [\"crm.delete_customer\"]\nadd   = [\"private\"]\n")]
#[case::a_sink_named("[[label]]\ntools = [\"crm.*\"]\nadd   = [\"private\", \"write\"]\n")]
#[case::a_when_entry(
    "[[label]]\ntools = [\"crm.*\"]\nwhen  = 'args.x == 1'\nadd   = [\"private\"]\n"
)]
#[case::only_read_only_tools("[[label]]\ntools = [\"crm.list_*\"]\nadd   = [\"private\"]\n")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_doctor_does_not_warn_of_an_entry_the_operator_meant(#[case] labels: &str) {
    // An exact name, an entry with a sink, a `when` entry, and an entry
    // whose every tool is marked `readOnlyHint: true` (read whatever
    // `trust_annotations` says) give no warning.
    let setup = Setup::new().await;
    setup.wired();
    let server = crm(&CRM);
    let checks = doctor_with(&setup, &server, labels);
    let warned: Vec<&Value> = checks
        .iter()
        .filter(|c| c["status"] == "warn" && c.to_string().contains("crm."))
        .collect();
    assert!(warned.is_empty(), "{labels}: {warned:#?}");
}

#[rstest::rstest]
#[case::six_tools_one_more(6)]
#[case::seven_tools_two_more(7)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_doctor_names_at_most_five_tools_sorted_with_the_count_of_the_rest(
    #[case] count: usize,
) {
    // #346's criterion: 6 unmarked tools give 5 named "and 1 more". The
    // server lists them in reverse, so the five named are the first sorted.
    let setup = Setup::new().await;
    setup.wired();
    let all = ["a", "b", "c", "d", "e", "f", "g"];
    let tools: Vec<(&str, Option<bool>)> = all[..count].iter().rev().map(|n| (*n, None)).collect();
    let server = crm(&tools);
    let checks = doctor_with(
        &setup,
        &server,
        "[[label]]\ntools = [\"crm.*\"]\nadd   = [\"private\"]\n",
    );
    let warned = warnings_naming(&checks, "crm.*");
    assert_eq!(warned.len(), 1, "{checks:#?}");
    let warning = warned[0].to_string();
    for first in &all[..5] {
        assert!(
            warning.contains(&format!("`crm.{first}`")),
            "crm.{first} is not named: {warning}"
        );
    }
    for rest in &all[5..count] {
        assert!(
            !warning.contains(&format!("`crm.{rest}`")),
            "crm.{rest} is named: {warning}"
        );
    }
    let more = format!("{} more", count - 5);
    assert!(
        warning.contains(&more),
        "the count of the rest ({more:?}) is not given: {warning}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_a_hostile_tool_name_reaches_no_terminal_raw() {
    // #346's criterion: each name in the warning is escaped as untrusted
    // text is. A server's tool name with control, bidi and invisible
    // characters (which `serve`'s listing leaves out, cli.md, `tools`)
    // must not reach stdout or stderr raw, escaped or left out; the
    // warning still names the plain unmarked tool beside it.
    let setup = Setup::new().await;
    setup.wired();
    let hostile = format!("wipe{HOSTILE}");
    let server = crm(&[
        (hostile.as_str(), None),
        ("email_customer", Some(false)),
        ("list_customers", Some(true)),
    ]);
    let checks = doctor_with(
        &setup,
        &server,
        "[[label]]\ntools = [\"crm.*\"]\nadd   = [\"private\"]\n",
    );
    let warned = warnings_naming(&checks, "crm.*");
    assert_eq!(warned.len(), 1, "one warning for the entry: {checks:#?}");
    assert!(
        warned[0].to_string().contains("crm.email_customer"),
        "{}",
        warned[0]
    );
    // The ruling of 03:51 on #346: a tool `serve` leaves out is neither
    // named nor counted. The entry covers the two usable tools, one of
    // them unmarked.
    assert_eq!(
        wildcard_reads(&checks),
        json!([{
            "pattern": "crm.*",
            "count": 2,
            "unmarked": 1,
            "tools": ["crm.email_customer"],
        }]),
        "{checks:#?}"
    );
    let warning = warned[0].to_string();
    for counted in ["its 2 tools", "1 of them"] {
        assert!(warning.contains(counted), "{counted:?} is not in {warning}");
    }
    let mut problems = Vec::new();
    for args in [vec!["--timeout", "2s"], vec!["--timeout", "2s", "--json"]] {
        let run = setup.doctor(&args, &[]);
        for (stream, text) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
            let raw = raw_chars(text);
            if !raw.is_empty() {
                problems.push(format!("doctor {} ({stream}): raw {raw:?}", args.join(" ")));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_the_wildcard_warning_keeps_doctor_at_exit_0() {
    // #346's criterion: the warning does not change the exit code rules
    // `doctor` has for warnings (cli.md: exit 0 when no check fails,
    // warnings allowed), with or without `--json`.
    let setup = Setup::new().await;
    setup.wired();
    let server = crm(&CRM);
    doctor_with(
        &setup,
        &server,
        "[[label]]\ntools = [\"crm.*\"]\nadd   = [\"private\"]\n",
    );
    let (json, checks) = setup.report(&[]);
    assert_eq!(warnings_naming(&checks, "crm.*").len(), 1, "{checks:#?}");
    let failed: Vec<&Value> = checks.iter().filter(|c| c["status"] == "fail").collect();
    assert!(failed.is_empty(), "a check fails: {failed:#?}");
    assert_eq!(json.code, Some(0), "doctor --json: {}", json.stderr);
    let text = setup.doctor(&["--timeout", "2s"], &[]);
    assert_eq!(
        text.code,
        Some(0),
        "doctor: {}\n{}",
        text.stdout,
        text.stderr
    );
}

// --- the architect's review of #286 (F2): criterion 8, doctor's half -------------------
//
// Appended to crates/callgate-cli/tests/it/doctor.rs. `doctor` has its own
// policy check (`policy_check` in crates/callgate/src/doctor.rs), with its
// own lint and its own skip of preset rules; no test runs it with a preset
// callgate has.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_006_doctor_takes_a_preset_without_a_warning() {
    let setup = Setup::new().await;
    setup.wired();
    // Where `callgate init` puts it, callgate's own config directory: one
    // beside the project shares its directory, which `doctor` warns of
    // (the ruling on #309), as `healthy_default` does.
    let path = own_config_dir(setup.home.path()).join("callgate.toml");
    std::fs::create_dir_all(path.parent().expect("a directory")).expect("the directory");
    setup.config_at(
        &path,
        &setup.svc(),
        "[policy]\npresets = [\"no-trifecta\"]\n\n[approvals]\nchannels = [\"terminal\"]\n",
    );
    let (_, checks) = setup.report(&[]);
    let policy = check(&checks, "policy");
    // `no-trifecta/base` allows every tool by design: not a lint warning.
    assert_eq!(policy["status"], "ok", "{policy}");
    assert_eq!(
        policy["details"]["presets"],
        json!(["no-trifecta"]),
        "{policy}"
    );
    assert_eq!(policy["details"]["broad_allows"], json!([]), "{policy}");
    assert_eq!(policy["details"]["rules"], json!(3), "{policy}");
    assert!(
        policy["message"]
            .as_str()
            .is_some_and(|m| m.contains("no-trifecta")),
        "the preset is not named: {policy}"
    );
}

/// EXE-005 (C1 of the architect's review of #251): `doctor` starts the
/// type checker as `serve` starts it and checks a trivial script with it,
/// in the sandbox check. Its path and the time it took are in the
/// details. One that does not start leaves every script unchecked (they
/// still run, and the gate still checks every call), so the sandbox check
/// warns, naming why, with the fix.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_005_doctor_starts_the_type_checker_as_serve_does() {
    let setup = Setup::new().await;
    setup.healthy();
    setup.wired();
    let (run, checks) = setup.report(&[]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    let sandbox = check(&checks, "sandbox");
    assert_eq!(sandbox["status"], "ok", "{sandbox}");
    assert!(
        sandbox["details"]["type_checker"]
            .as_str()
            .is_some_and(|path| path.ends_with("callgate-typecheck")),
        "the type checker's path is not in the details: {sandbox}"
    );
    assert!(
        sandbox["details"]["type_check_ms"].is_u64(),
        "the type check's time is not in the details: {sandbox}"
    );

    // One that exits at once: a warning, with why and the fix.
    let broken = setup.project.path().join("broken-typecheck");
    std::fs::write(&broken, "#!/bin/sh\nexit 1\n").expect("script");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let (run, checks) = setup.report(&[("CALLGATE_TYPECHECK", &broken.display().to_string())]);
    assert_eq!(run.code, Some(0), "a warning fails nothing: {}", run.stderr);
    let sandbox = check(&checks, "sandbox");
    assert_eq!(sandbox["status"], "warn", "{sandbox}");
    let message = sandbox["message"].as_str().expect("message");
    assert!(
        message.contains("the type checker, callgate-typecheck, did not start")
            && message.contains("scripts run unchecked"),
        "{message}"
    );
    assert!(
        sandbox["fix"]
            .as_str()
            .is_some_and(|fix| fix.contains("CALLGATE_TYPECHECK")),
        "{sandbox}"
    );
}

/// #490 (the ruling's `doctor` line): a stdio mock named `name` with one
/// tool, `ping`, and `extra` scenario fields (`list_result`, `revision`).
fn listed_mock(name: &str, extra: Value) -> StdioMock {
    let mut definition = json!({
        "name": name,
        "tools": [{"name": "ping", "description": "Answers pong.",
                   "inputSchema": {"type": "object"}}],
        "responses": {"ping": {"text": "pong"}}
    });
    if let (Some(base), Value::Object(more)) = (definition.as_object_mut(), extra) {
        base.extend(more);
    }
    StdioMock::new(&Scenario::from_json(&definition.to_string()).expect("a scenario"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_005_doctor_notes_a_server_listed_on_every_request() {
    // The ruling on #490: in the `servers` check, a server whose listing
    // came with `ttlMs: 0`, sent (`zeroed`) or filled by rmcp on 2026-07-28
    // (`filled`), and that has no `listing_ttl_min`, gets a note on its
    // line: it is listed again on every request, and `listing_ttl_min`
    // keeps its listing. The check's status is unchanged. No note for a
    // server with the key (`keyed`), with a `ttlMs` above 0 (`hinted`), or
    // with none on 2025-11-25, which is kept to the cap (`legacy`).
    //
    // In `--json` the note is a field of the server's entry; the proposed
    // name is `listed_on_every_request`, `true` on a noted entry. The test
    // takes a missing field or `false` as no note.
    let setup = Setup::new().await;
    let servers = [
        (
            "zeroed",
            listed_mock("zeroed", json!({"list_result": {"ttlMs": 0}})),
            "",
        ),
        ("filled", listed_mock("filled", json!({})), ""),
        (
            "keyed",
            listed_mock("keyed", json!({"list_result": {"ttlMs": 0}})),
            "listing_ttl_min = \"10m\"\n",
        ),
        (
            "hinted",
            listed_mock("hinted", json!({"list_result": {"ttlMs": 600_000}})),
            "",
        ),
        (
            "legacy",
            listed_mock("legacy", json!({"revision": "2025-11-25"})),
            "",
        ),
    ];
    let entries: String = servers
        .iter()
        .map(|(name, mock, keys)| {
            let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
            format!(
                "[server.{name}]\ncommand = {:?}\nargs    = [{}]\n{keys}\n",
                mock.program().display().to_string(),
                args.join(", ")
            )
        })
        .collect();
    let tools: Vec<String> = servers
        .iter()
        .map(|(name, _, _)| format!("\"{name}.ping\""))
        .collect();
    let path = own_config_dir(setup.home.path()).join("callgate.toml");
    std::fs::create_dir_all(path.parent().expect("a directory")).expect("the directory");
    setup.config_at(
        &path,
        &entries,
        &format!(
            "[[rule]]\nid      = \"reads\"\ntools   = [{}]\nverdict = \"allow\"\n",
            tools.join(", ")
        ),
    );
    let noted = ["zeroed", "filled"];

    // `--json`: the field on each answering server's entry.
    let (_run, checks) = setup.report(&[]);
    let check = check(&checks, "servers").clone();
    assert_eq!(
        check["status"], "ok",
        "the note changed the status: {check:#}"
    );
    for (name, _, _) in &servers {
        let entry = check["details"]["servers"]
            .as_array()
            .and_then(|all| all.iter().find(|e| e["name"] == *name))
            .unwrap_or_else(|| panic!("no entry for {name}: {check:#}"));
        assert_eq!(entry["status"], "ok", "{name}: {entry}");
        let field = &entry["listed_on_every_request"];
        if noted.contains(name) {
            assert_eq!(field, &json!(true), "{name} is not noted: {entry}");
        } else {
            assert!(
                field.is_null() || field == &json!(false),
                "{name} is noted: {entry}"
            );
        }
    }

    // Text: the note is on the server's part of the `servers` line, the
    // part from its name to the next server's.
    let run = setup.doctor(&["--timeout", "2s"], &[]);
    let line = run
        .stdout
        .lines()
        .find(|line| line.split_whitespace().nth(1) == Some("servers"))
        .unwrap_or_else(|| panic!("no servers line: {}", run.stdout))
        .to_owned();
    assert!(line.starts_with("ok "), "{line}");
    let mut starts: Vec<(usize, &str)> = servers
        .iter()
        .map(|(name, _, _)| {
            let at = line
                .find(&format!("{name} ("))
                .unwrap_or_else(|| panic!("{name} is not on the servers line: {line}"));
            (at, *name)
        })
        .collect();
    starts.sort_unstable();
    for (index, (at, name)) in starts.iter().enumerate() {
        let end = starts.get(index + 1).map_or(line.len(), |(next, _)| *next);
        let part = &line[*at..end];
        if noted.contains(name) {
            assert!(
                part.contains("listing_ttl_min") && part.contains("every request"),
                "{name} has no note: {part:?}\n{line}"
            );
        } else {
            assert!(
                !part.contains("listing_ttl_min") && !part.contains("every request"),
                "{name} is noted: {part:?}\n{line}"
            );
        }
    }
}

// --- #584: a macOS that cannot bound a worker ----------------------------------------

/// #584, item 3 of the ruling 8128469216: the warning on a macOS before
/// 15.4 (a Darwin release below 24.4), for the release `24.3.0`. Its
/// golden, to the byte: it says that nothing bounds what a worker holds
/// outside its memory limit there, that macOS 15.4 or later does, and why.
const UNBOUNDED_MACOS: &str = "this macOS (kernel release 24.3.0) does not bound what a worker \
                               holds outside its memory limit, such as the stack of code a \
                               script parses while it runs; macOS 15.4 or later does (before \
                               it, an exec under an address-space limit can panic the kernel, \
                               so callgate sets none)";
/// Its fix, to the byte.
const UNBOUNDED_MACOS_FIX: &str =
    "update to macOS 15.4 or later to bound each worker's address space";

/// The ruling 8130926689 on #584: the warning for a macOS build of callgate
/// for x86_64, which sets no limit on any release, for the release
/// `24.4.0`. Its golden, to the byte: which build it is, what is not
/// bounded, which build bounds it, and why this one does not.
const UNBOUNDED_X86_64: &str = "this callgate is a build for x86_64, which does not bound what \
                                a worker holds outside its memory limit on macOS (kernel \
                                release 24.4.0), such as the stack of code a script parses \
                                while it runs; an arm64 build does, on macOS 15.4 or later \
                                (under Rosetta 2 the kernel refuses the limit an x86_64 worker \
                                sets, and none has run on an Intel Mac, so callgate sets none)";
/// Its fix, to the byte.
const UNBOUNDED_X86_64_FIX: &str = "on Apple silicon, use the darwin-arm64 build of callgate, on \
                                    macOS 15.4 or later, to bound each worker's address space; \
                                    no build bounds it on an Intel Mac yet";

/// #584, item 3 of the ruling 8128469216: on a macOS before 15.4,
/// `doctor`'s sandbox check says once that nothing bounds what a worker
/// holds outside its memory limit, with why and the fix, and its details
/// name the reason (the ruling 8130926689). A warning alone does not fail
/// doctor. From 15.4 it says nothing of it. A test-hooks build takes the
/// release from `CALLGATE_TEST_KERNEL_RELEASE` and the build's architecture
/// from `CALLGATE_TEST_ARCH`, on every platform, so the text is held where
/// the tests run; a normal build reads only the kernel's and its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_doctor_warns_once_on_a_macos_that_cannot_bound_a_worker() {
    let setup = Setup::new().await;
    setup.healthy();
    setup.wired();
    let (run, checks) = setup.report(&[
        ("CALLGATE_TEST_KERNEL_RELEASE", "24.3.0"),
        ("CALLGATE_TEST_ARCH", "aarch64"),
    ]);
    assert_eq!(
        run.code,
        Some(0),
        "a warning alone is exit 0: {}",
        run.stderr
    );
    let sandbox = check(&checks, "sandbox");
    assert_eq!(sandbox["status"], "warn", "{sandbox}");
    let message = sandbox["message"].as_str().unwrap_or_default();
    assert_eq!(message.matches(UNBOUNDED_MACOS).count(), 1, "{sandbox}");
    let fix = sandbox["fix"].as_str().unwrap_or_default();
    assert_eq!(fix.matches(UNBOUNDED_MACOS_FIX).count(), 1, "{sandbox}");
    assert!(!message.contains("x86_64"), "one reason: {sandbox}");
    let details = &sandbox["details"];
    assert_eq!(details["address_space"], "unbounded", "{sandbox}");
    assert_eq!(details["reason"], "release", "{sandbox}");
    assert_eq!(details["kernel_release"], "24.3.0", "{sandbox}");
    assert_eq!(details["architecture"], "aarch64", "{sandbox}");
    for other in checks.iter().filter(|c| c["name"] != "sandbox") {
        assert!(
            !other.to_string().contains("15.4"),
            "only the sandbox check says it: {other}"
        );
    }

    let (_, checks) = setup.report(&[
        ("CALLGATE_TEST_KERNEL_RELEASE", "24.4.0"),
        ("CALLGATE_TEST_ARCH", "aarch64"),
    ]);
    for each in &checks {
        assert!(
            !each.to_string().contains("15.4"),
            "a macOS that bounds its workers is not warned of: {each}"
        );
    }
}

/// The ruling 8130926689 on #584: a macOS build of callgate for x86_64 sets
/// no address-space limit on any release, so `doctor`'s sandbox check
/// warns once with that reason, its fix, and `"reason": "architecture"` in
/// its details: on 24.4.0, and on 24.3.0, where the release would be a
/// reason too and only the build's is given. With the architecture alone
/// set, the release is the host's: on macOS it warns with that release,
/// and off macOS (no kernel release) it says nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_doctor_warns_once_on_an_x86_64_macos_build() {
    let setup = Setup::new().await;
    setup.healthy();
    setup.wired();
    for release in ["24.4.0", "24.3.0"] {
        let (run, checks) = setup.report(&[
            ("CALLGATE_TEST_KERNEL_RELEASE", release),
            ("CALLGATE_TEST_ARCH", "x86_64"),
        ]);
        assert_eq!(run.code, Some(0), "{release}: {}", run.stderr);
        let sandbox = check(&checks, "sandbox");
        assert_eq!(sandbox["status"], "warn", "{release}: {sandbox}");
        let golden = UNBOUNDED_X86_64.replace("24.4.0", release);
        let message = sandbox["message"].as_str().unwrap_or_default();
        assert_eq!(message.matches(&golden).count(), 1, "{sandbox}");
        assert!(
            !message.contains("this macOS (kernel"),
            "one reason: {sandbox}"
        );
        let fix = sandbox["fix"].as_str().unwrap_or_default();
        assert_eq!(fix.matches(UNBOUNDED_X86_64_FIX).count(), 1, "{sandbox}");
        assert!(!fix.contains(UNBOUNDED_MACOS_FIX), "one fix: {sandbox}");
        let details = &sandbox["details"];
        assert_eq!(details["address_space"], "unbounded", "{sandbox}");
        assert_eq!(details["reason"], "architecture", "{sandbox}");
        assert_eq!(details["kernel_release"], release, "{sandbox}");
        assert_eq!(details["architecture"], "x86_64", "{sandbox}");
        for other in checks.iter().filter(|c| c["name"] != "sandbox") {
            assert!(
                !other.to_string().contains("x86_64"),
                "only the sandbox check says it: {other}"
            );
        }
    }

    // With only the architecture set, the kernel release is the host's. On
    // macOS that is a real one, so the x86_64 build is warned of with it
    // (the architect's results 8138249586 on #584). Off macOS there is
    // none: no macOS, no warning.
    let (_, checks) = setup.report(&[("CALLGATE_TEST_ARCH", "x86_64")]);
    let sandbox = check(&checks, "sandbox");
    if cfg!(target_os = "macos") {
        let details = &sandbox["details"];
        let release = details["kernel_release"].as_str().unwrap_or_default();
        assert!(!release.is_empty(), "the host's release: {sandbox}");
        assert_eq!(sandbox["status"], "warn", "{sandbox}");
        assert_eq!(details["address_space"], "unbounded", "{sandbox}");
        assert_eq!(details["reason"], "architecture", "{sandbox}");
        assert_eq!(details["architecture"], "x86_64", "{sandbox}");
        let golden = UNBOUNDED_X86_64.replace("24.4.0", release);
        let message = sandbox["message"].as_str().unwrap_or_default();
        assert_eq!(message.matches(&golden).count(), 1, "{sandbox}");
    } else {
        assert!(sandbox["details"]["address_space"].is_null(), "{sandbox}");
        for each in &checks {
            assert!(
                !each.to_string().contains("Rosetta"),
                "no macOS, no warning: {each}"
            );
        }
    }
}

/// #584, the reviewer's finding 2 (8130507018): `doctor` starts its
/// worker for the config's `memory_mb` and runs its script with that limit.
/// At 512 MiB, above the default 256, the sandbox check must not fail: a
/// worker started for the default would refuse the script's run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_doctor_starts_its_worker_for_the_configs_memory_limit() {
    let setup = Setup::new().await;
    setup.config(
        &format!("{}\n{}", setup.svc(), setup.web()),
        "[execute.limits]\nmemory_mb = 512\n\n[[rule]]\nid      = \"reads\"\ntools   = [\"svc.ping\", \"web.fetch\"]\nverdict = \"allow\"\n",
    );
    setup.wired();
    let (run, checks) = setup.report(&[]);
    let sandbox = check(&checks, "sandbox");
    assert_ne!(sandbox["status"], "fail", "{sandbox}\n{}", run.stderr);
    let message = sandbox["message"].as_str().unwrap_or_default();
    assert!(message.contains("ran a script"), "{sandbox}");
}

/// #584, item 3 of the ruling 8128469216: `callgate check` says it once too,
/// as a warning with the fix as its hint, on stderr and in `--json`; a
/// warning alone leaves the config valid. From 15.4 it says nothing of it.
#[test]
fn exe_003_check_warns_once_on_a_macos_that_cannot_bound_a_worker() {
    let project = tempfile::tempdir().expect("project");
    let home = tempfile::tempdir().expect("home");
    std::fs::write(project.path().join("callgate.toml"), "version = 1\n").expect("config");
    let checked = |release: &str| {
        callgate_with_env(
            project.path(),
            home.path(),
            &[
                ("CALLGATE_TEST_KERNEL_RELEASE", release),
                ("CALLGATE_TEST_ARCH", "aarch64"),
            ],
            &["check", "--json", "callgate.toml"],
        )
    };

    let run = checked("24.3.0");
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let document: Value = serde_json::from_str(&run.stdout).expect("one JSON document");
    assert_eq!(document["valid"], true, "{document}");
    let warnings: Vec<&Value> = document["warnings"]
        .as_array()
        .map(|all| {
            all.iter()
                .filter(|w| w.to_string().contains("15.4"))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(warnings.len(), 1, "{document}");
    assert_eq!(warnings[0]["message"], UNBOUNDED_MACOS, "{document}");
    assert_eq!(warnings[0]["hint"], UNBOUNDED_MACOS_FIX, "{document}");
    assert_eq!(
        run.stderr.matches(UNBOUNDED_MACOS).count(),
        1,
        "{}",
        run.stderr
    );

    let run = checked("24.4.0");
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        !run.stdout.contains("15.4") && !run.stderr.contains("15.4"),
        "{}\n{}",
        run.stdout,
        run.stderr
    );
}

/// The ruling 8130926689 on #584: `callgate check` says once that an x86_64
/// macOS build bounds no worker, with its fix as the hint, on stderr and in
/// `--json`, on a release that would otherwise get the limit.
#[test]
fn exe_003_check_warns_once_on_an_x86_64_macos_build() {
    let project = tempfile::tempdir().expect("project");
    let home = tempfile::tempdir().expect("home");
    std::fs::write(project.path().join("callgate.toml"), "version = 1\n").expect("config");
    let run = callgate_with_env(
        project.path(),
        home.path(),
        &[
            ("CALLGATE_TEST_KERNEL_RELEASE", "24.4.0"),
            ("CALLGATE_TEST_ARCH", "x86_64"),
        ],
        &["check", "--json", "callgate.toml"],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let document: Value = serde_json::from_str(&run.stdout).expect("one JSON document");
    assert_eq!(document["valid"], true, "{document}");
    let warnings: Vec<&Value> = document["warnings"]
        .as_array()
        .map(|all| {
            all.iter()
                .filter(|w| w.to_string().contains("x86_64"))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(warnings.len(), 1, "{document}");
    assert_eq!(warnings[0]["message"], UNBOUNDED_X86_64, "{document}");
    assert_eq!(warnings[0]["hint"], UNBOUNDED_X86_64_FIX, "{document}");
    assert_eq!(
        run.stderr.matches(UNBOUNDED_X86_64).count(),
        1,
        "{}",
        run.stderr
    );
}

/// What the I8 family probes' own calls give this user with no sandbox (#620,
/// condition 3): `None` when the socket opens, else the errno that sends
/// the probe to its stand-in. By the names `doctor` reports.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn families_unconfined() -> Vec<(&'static str, Option<i32>)> {
    use rustix::net::{AddressFamily, Protocol, SocketType, ipproto};
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut families: Vec<(&str, AddressFamily, SocketType, Option<Protocol>)> = vec![(
        "raw",
        AddressFamily::INET,
        SocketType::RAW,
        Some(ipproto::ICMP),
    )];
    #[cfg(target_os = "linux")]
    families.extend([
        // rustix names AF_ALG on Fuchsia only: Linux's number,
        // include/linux/socket.h.
        (
            "af_alg",
            AddressFamily::from_raw(38),
            SocketType::SEQPACKET,
            None,
        ),
        (
            "packet",
            AddressFamily::PACKET,
            SocketType::RAW,
            Some(rustix::net::eth::ALL),
        ),
        // NETLINK_ROUTE is protocol 0.
        ("netlink", AddressFamily::NETLINK, SocketType::RAW, None),
        ("vsock", AddressFamily::VSOCK, SocketType::STREAM, None),
    ]);
    families
        .into_iter()
        .map(|(name, family, kind, protocol)| {
            let before = rustix::net::socket(family, kind, protocol)
                .err()
                .map(|errno| errno.raw_os_error());
            (name, before)
        })
        .collect()
}

/// #620, condition 3 (8139973856), and builder 3's design (8139714623):
/// `doctor` runs the I8 network probes (`unix`, `dns` and `raw` on both
/// platforms; `af_alg`, `packet`, `netlink` and `vsock` on Linux) and
/// counts them in `probes_refused`, and a stand-in is never silent: the
/// sandbox check's `stand_in` names each family refused by stand-in with
/// the errno its own call gave before confinement, and the text prints the
/// family as refused by stand-in.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_002_doctor_runs_the_network_probes_and_names_each_stand_in() {
    let setup = Setup::new().await;
    setup.healthy_default();
    setup.wired();
    let (run, checks) = setup.report(&[]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    let sandbox = check(&checks, "sandbox");
    assert_eq!(sandbox["status"], sandbox_when_working(), "{sandbox}");
    let refused: Vec<&str> = sandbox["details"]["probes_refused"]
        .as_array()
        .unwrap_or_else(|| panic!("no probes_refused: {sandbox}"))
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut names = vec!["unix", "dns", "raw"];
    if cfg!(target_os = "linux") {
        names.extend(["af_alg", "packet", "netlink", "vsock"]);
    }
    for name in &names {
        assert!(
            refused.contains(name),
            "doctor did not run `{name}`: {refused:?}"
        );
    }

    // Condition 3 as corrected by 8158447369: not built in, or refused to
    // this process.
    let reasons = [
        rustix::io::Errno::AFNOSUPPORT,
        rustix::io::Errno::PROTONOSUPPORT,
        rustix::io::Errno::PERM,
        rustix::io::Errno::ACCESS,
    ]
    .map(rustix::io::Errno::raw_os_error);
    let mut want = serde_json::Map::new();
    for (name, before) in families_unconfined() {
        let Some(errno) = before else { continue };
        assert!(
            reasons.contains(&errno),
            "`{name}`'s own call gives errno {errno} here, no reason for a stand-in: its probe \
             is inconclusive on this host (redteam/sandbox.rs holds that case)"
        );
        want.insert(name.to_owned(), json!(errno));
    }
    assert_eq!(
        sandbox["details"]["stand_in"],
        Value::Object(want.clone()),
        "the families refused by stand-in, each with its errno: {sandbox}"
    );

    let text = setup.doctor(&["--timeout", "2s"], &[]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    for name in want.keys() {
        assert!(
            text.stdout
                .lines()
                .any(|line| line.contains(name.as_str()) && line.contains("stand-in")),
            "the text does not print `{name}` as refused by stand-in:\n{}",
            text.stdout
        );
    }
}

/// `callgate doctor --json` where `socket` for each family in `refused`
/// answers its errno, as under a container's filter, and everything else is
/// as it was: the exit code and the sandbox check.
#[cfg(target_os = "linux")]
fn sandbox_where_refused(setup: &Setup, refused: &[(&str, i32)]) -> (Run, Value) {
    let mut command =
        std::process::Command::new(callgate_testkit::refuse_sockets::refuse_sockets_path());
    command
        .args(
            refused
                .iter()
                .map(|(family, errno)| format!("{family}={errno}")),
        )
        .args(["--", env!("CARGO_BIN_EXE_callgate"), "doctor", "--json"])
        .args(["--timeout", "2s"]);
    let run = crate::support::run_with_env(
        &mut command,
        setup.project.path(),
        setup.home.path(),
        &[
            ("CALLGATE_SECRET_SVC_TOKEN", TOKEN),
            ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY),
        ],
        Duration::from_secs(60),
    );
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", run.stdout, run.stderr));
    let checks = document["checks"].as_array().expect("checks").clone();
    let sandbox = check(&checks, "sandbox").clone();
    (run, sandbox)
}

/// 8158447369, finding 1: a container's filter or a security module refuses
/// a family before the worker confines itself. The sandbox works all the
/// same, so the check passes, and says the family was refused by stand-in.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_002_doctor_passes_where_a_filter_outside_refuses_a_family() {
    let (eperm, eacces) = (
        rustix::io::Errno::PERM.raw_os_error(),
        rustix::io::Errno::ACCESS.raw_os_error(),
    );
    let setup = Setup::new().await;
    setup.healthy_default();
    setup.wired();
    let (run, sandbox) = sandbox_where_refused(&setup, &[("af_alg", eperm), ("vsock", eacces)]);
    assert_eq!(run.code, Some(0), "{sandbox}\n{}", run.stderr);
    assert_eq!(sandbox["status"], sandbox_when_working(), "{sandbox}");
    let message = sandbox["message"].as_str().expect("a message");
    assert!(message.contains("stand-in"), "{message}");
    for (family, errno) in [("af_alg", eperm), ("vsock", eacces)] {
        assert_eq!(sandbox["details"]["stand_in"][family], errno, "{sandbox}");
        assert!(message.contains(family), "{family}: {message}");
    }
}

/// The same with an errno callgate has no rule for: the family was not
/// tested, so the check fails, and it says that and not that the worker is
/// missing. What was refused before it is still shown.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_002_doctor_fails_on_a_family_it_could_not_test_and_says_so() {
    let (eperm, einval) = (
        rustix::io::Errno::PERM.raw_os_error(),
        rustix::io::Errno::INVAL.raw_os_error(),
    );
    let setup = Setup::new().await;
    setup.healthy_default();
    setup.wired();
    let refused = [("af_alg", eperm), ("netlink", einval)];
    let (run, sandbox) = sandbox_where_refused(&setup, &refused);
    assert_eq!(run.code, Some(1), "{sandbox}\n{}", run.stderr);
    assert_eq!(sandbox["status"], "fail", "{sandbox}");
    let message = sandbox["message"].as_str().expect("a message");
    for said in [
        "`netlink`",
        &format!("os error {einval}"),
        "before the sandbox was on",
        "not tested on this host",
    ] {
        assert!(message.contains(said), "{said}: {message}");
    }
    let fix = sandbox["fix"].as_str().expect("a fix");
    assert!(fix.starts_with("report it"), "{fix}");
    assert!(!fix.contains("CALLGATE_WORKER"), "{fix}");
    let before: Vec<&str> = sandbox["details"]["probes_refused"]
        .as_array()
        .unwrap_or_else(|| panic!("no probes_refused: {sandbox}"))
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        before.contains(&"unix") && before.contains(&"af_alg"),
        "{before:?}"
    );
    assert!(!before.contains(&"netlink"), "{before:?}");
    assert_eq!(sandbox["details"]["stand_in"]["af_alg"], eperm, "{sandbox}");
}

/// #692: a config that is there and cannot be looked at, here because its
/// directory is another's, is not a missing one: every command names the
/// file and the system's error, and does not go on without it.
#[cfg(target_os = "linux")]
#[test]
fn dx_001_a_config_that_cannot_be_read_is_not_a_missing_one() {
    use std::os::unix::fs::PermissionsExt;
    let project = tempfile::tempdir().expect("project");
    let home = tempfile::tempdir().expect("home");
    let config = tempfile::tempdir().expect("config");
    let own = config.path().join("callgate");
    std::fs::create_dir(&own).expect("the config directory");
    let file = own.join("callgate.toml");
    std::fs::write(&file, "version = 1\n").expect("the config");
    let mode = |mode| {
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };
    mode(0o000);
    let shut = std::fs::metadata(&file).is_err();
    let env = [("XDG_CONFIG_HOME", config.path().to_str().expect("UTF-8"))];
    let runs = [
        &["doctor"][..],
        &["serve", "--stdio"],
        &["tools", "list"],
        &["approvals", "list"],
    ]
    .map(|args| {
        (
            args,
            callgate_with_env(project.path(), home.path(), &env, args),
        )
    });
    mode(0o700);
    assert!(shut, "this user can read a directory of mode 000");
    for (args, run) in runs {
        let said = format!("{}{}", run.stdout, run.stderr);
        assert_eq!(run.code, Some(1), "{args:?}: {said}");
        assert!(
            said.contains("callgate.toml") && said.contains("Permission denied"),
            "{args:?}: {said}"
        );
        assert!(!said.contains("no config found"), "{args:?}: {said}");
    }
}
