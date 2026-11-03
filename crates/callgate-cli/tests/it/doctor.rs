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

use crate::support::{Run, callgate_with_env};

const TOKEN: &str = "tok-CANARY-doctor-58a2";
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
        let http = MockServer::builder("web")
            .tool(MockTool::new("fetch").respond(Response::text("page")))
            .build()
            .serve_http()
            .await
            .expect("serve the HTTP mock");
        Setup {
            project: tempfile::tempdir().expect("project"),
            home: tempfile::tempdir().expect("home"),
            stdio,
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
        let config = format!(
            "version = 1\n\n[secrets]\nbackend = \"env\"\n\n[journal]\nstore = {:?}\n\n{servers}\n{rest}",
            format!(
                "sqlite:{}",
                self.project.path().join("journal.db").display()
            )
        );
        std::fs::write(self.project.path().join("callgate.toml"), config).expect("write config");
    }

    /// A healthy config: both servers, and a rule for each.
    fn healthy(&self) {
        self.config(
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

    /// `callgate doctor <args>` with the credential set, plus `env`.
    fn doctor(&self, args: &[&str], env: &[(&str, &str)]) -> Run {
        let mut all = vec!["doctor"];
        all.extend_from_slice(args);
        let mut vars = vec![("CALLGATE_SECRET_SVC_TOKEN", TOKEN)];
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
    setup.healthy();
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

/// `text` with timings, the mock's port and the test's directories replaced.
fn normalize(text: &str, setup: &Setup) -> String {
    let mut out = text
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
    std::fs::write(
        setup.project.path().join("callgate.toml"),
        "version = 1\n\n[server.a]\ncommand = \"a\"\narg = 1\n",
    )
    .expect("write");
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

    // A preset callgate does not know.
    setup.config(
        &setup.svc(),
        "[policy]\npresets = [\"no-such-preset\"]\n\n[[rule]]\nid      = \"reads\"\ntools   = [\"svc.ping\"]\nverdict = \"allow\"\n",
    );
    let (run, checks) = setup.report(&[]);
    let policy = check(&checks, "policy");
    assert_eq!(policy["status"], "fail", "{policy}");
    assert!(policy.to_string().contains("no-such-preset"), "{policy}");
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
