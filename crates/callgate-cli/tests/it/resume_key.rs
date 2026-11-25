//! APP-006 (#218), OQ3 and Q3 on #280: the resume key,
//! `callgate.resume-key`, which signs the `requestState` that resumes a
//! stored run. It is needed by the approval key's rule (OQ3), so in code
//! mode a configured channel needs it (Q4 on #280), and it is a ring in the
//! approval key's form, checked the same way (ruling 3 on #215). These are
//! the tests the approval key has (`approval_key.rs`), for the resume key:
//!
//! - missing, `serve` stops naming it and how to create it, on `env` and
//!   `file`; given, `serve` starts and never prints it;
//! - a value that is not a ring, or whose signing line has expired, stops
//!   `serve`, naming the line, never the value;
//! - the keychain makes it, so `serve` starts on a fresh keychain;
//! - `doctor`'s `secrets` check fails on a missing or bad key by the same
//!   rule, and never prints it.

use std::path::Path;

use serde_json::Value;

use crate::support::{Run, callgate_with_env};

/// A rule that asks for every call.
const ASKS: &str = "[[rule]]\nid      = \"ask-all\"\nverdict = \"ask\"\n";

/// A channel, in code mode (the default): runs can be stored.
const CHANNELS: &str = "[approvals]\nchannels = [\"terminal\"]\n";

/// The keys `serve` needs beside the resume key, each 32 bytes as base64.
const APPROVAL_KEY: (&str, &str) = (
    "CALLGATE_SECRET_CALLGATE_APPROVAL_KEY",
    "YXBwcm92YWwta2V5LWFwcC0wMDYtcmVzdW1lLWtleTI=",
);
const RESULT_KEY: (&str, &str) = (
    "CALLGATE_SECRET_CALLGATE_RESULT_KEY",
    "cmVzdWx0LWtleS1hcHAtMDA2LXJlc3VtZS1rZXktMzI=",
);
const JOURNAL_MAC: (&str, &str) = (
    "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
    "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
);

/// 32 bytes as base64: a valid one-line ring.
const RESUME_KEY: &str = "cmVzdW1lLWtleS1hcHAtMDA2LXEzLW9uLTI4MC0zMmI=";
/// Another valid key, for a ring of two lines.
const OTHER_KEY: &str = "b3RoZXItcmVzdW1lLWtleS1hcHAtMDA2LTMyYnl0ZXM=";

fn write_config(dir: &Path, backend: &str) {
    let journal = format!("sqlite:{}", dir.join("journal.db").display());
    let config = format!(
        "version = 1\n\n[journal]\nstore = {journal:?}\n\n[secrets]\n{backend}\n\n{CHANNELS}\n{ASKS}\n"
    );
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &config);
}

/// `callgate serve --stdio` with nothing on stdin: it starts, reads end of
/// input and exits 0, or fails at startup.
fn serve(dir: &Path, env: &[(&str, &str)]) -> Run {
    callgate_with_env(dir, dir, env, &["serve", "--stdio"])
}

#[track_caller]
fn assert_fails_naming(run: &Run, needles: &[&str]) {
    assert_ne!(
        run.code,
        Some(0),
        "serve started without a good resume key:\n{}",
        run.stderr
    );
    for needle in needles {
        assert!(
            run.stderr.contains(needle),
            "the error does not say {needle:?}:\n{}",
            run.stderr
        );
    }
}

#[track_caller]
fn assert_starts(run: &Run) {
    assert_eq!(run.code, Some(0), "serve did not start:\n{}", run.stderr);
}

/// `doctor --json`'s `secrets` check, and its exit code.
fn secrets_check(dir: &Path, env: &[(&str, &str)]) -> (Option<i32>, Value) {
    let run = callgate_with_env(dir, dir, env, &["doctor", "--json", "--timeout", "10s"]);
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("doctor --json: {e}: {}\n{}", run.stdout, run.stderr));
    let secrets = document["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["name"] == "secrets")
        .cloned()
        .unwrap_or_else(|| panic!("no secrets check: {document}"));
    (run.code, secrets)
}

#[test]
fn app_006_serve_needs_the_resume_key_when_runs_can_be_stored() {
    let dir = tempfile::tempdir().expect("dir");
    write_config(dir.path(), "backend = \"env\"");
    let others = [APPROVAL_KEY, RESULT_KEY];
    assert_fails_naming(
        &serve(dir.path(), &others),
        &[
            "callgate.resume-key",
            "export CALLGATE_SECRET_CALLGATE_RESUME_KEY=",
        ],
    );
    let mut all = others.to_vec();
    all.push(("CALLGATE_SECRET_CALLGATE_RESUME_KEY", RESUME_KEY));
    let run = serve(dir.path(), &all);
    assert_starts(&run);
    assert!(
        !run.stderr.contains(RESUME_KEY),
        "the key was printed:\n{}",
        run.stderr
    );

    // The `file` backend: a secrets file with the other keys only.
    let file = dir.path().join("secrets.toml");
    callgate_testkit::home::write_secrets_file(
        &file,
        &[
            ("callgate.approval-key", APPROVAL_KEY.1),
            ("callgate.result-key", RESULT_KEY.1),
        ],
    );
    let backend = format!(
        "backend = \"file\"\nfile = {:?}",
        file.display().to_string()
    );
    write_config(dir.path(), &backend);
    assert_fails_naming(
        &serve(dir.path(), &[]),
        &[
            "callgate.resume-key",
            r#""callgate.resume-key" = "<base64>""#,
        ],
    );
    callgate_testkit::home::write_secrets_file(
        &file,
        &[
            ("callgate.approval-key", APPROVAL_KEY.1),
            ("callgate.result-key", RESULT_KEY.1),
            ("callgate.resume-key", RESUME_KEY),
        ],
    );
    assert_starts(&serve(dir.path(), &[]));
}

#[test]
fn app_006_a_bad_resume_key_names_the_line_never_the_value() {
    // Not base64, a bad second line, a repeated key, and an expired signing
    // (first) line: each stops `serve`, naming the secret and the line.
    let dir = tempfile::tempdir().expect("dir");
    write_config(dir.path(), "backend = \"env\"");
    let second_bad = format!("{RESUME_KEY}\nnot-a-key-CANARY-77");
    let repeated = format!("{RESUME_KEY}\n{RESUME_KEY} 2099-01-01T00:00:00Z");
    let expired = format!("{RESUME_KEY} 2020-01-01T00:00:00Z\n{OTHER_KEY}");
    for (value, line) in [
        ("not-base64-CANARY-77!!", "line 1"),
        (second_bad.as_str(), "line 2"),
        (repeated.as_str(), "line 2"),
        (expired.as_str(), "line 1"),
    ] {
        let run = serve(
            dir.path(),
            &[
                APPROVAL_KEY,
                RESULT_KEY,
                ("CALLGATE_SECRET_CALLGATE_RESUME_KEY", value),
            ],
        );
        assert_fails_naming(&run, &["callgate.resume-key", line]);
        for secret in ["CANARY", RESUME_KEY, OTHER_KEY] {
            assert!(
                !run.stderr.contains(secret),
                "the error quotes the value:\n{}",
                run.stderr
            );
        }
    }
}

#[test]
fn app_006_the_keychain_makes_the_resume_key() {
    // A fresh (mock) keychain holds no key: `serve` makes the keys it
    // needs, the resume key among them, and starts; a second start reads
    // them back.
    let dir = tempfile::tempdir().expect("dir");
    write_config(dir.path(), "backend = \"keychain\"");
    let mock = [("CALLGATE_TEST_KEYCHAIN", "mock")];
    assert_starts(&serve(dir.path(), &mock));
    assert_starts(&serve(dir.path(), &mock));
    let (_, secrets) = secrets_check(dir.path(), &mock);
    assert_eq!(secrets["status"], "ok", "{secrets}");
}

#[test]
fn app_006_doctor_checks_the_resume_key() {
    let dir = tempfile::tempdir().expect("dir");
    write_config(dir.path(), "backend = \"env\"");
    let base = [APPROVAL_KEY, RESULT_KEY, JOURNAL_MAC];

    // Missing: the check fails, naming the secret and how to create it.
    let (code, secrets) = secrets_check(dir.path(), &base);
    assert_eq!(secrets["status"], "fail", "{secrets}");
    assert!(
        secrets.to_string().contains("callgate.resume-key"),
        "{secrets}"
    );
    assert!(
        secrets["fix"]
            .as_str()
            .unwrap_or_default()
            .contains("export CALLGATE_SECRET_CALLGATE_RESUME_KEY="),
        "{secrets}"
    );
    assert_eq!(code, Some(1));

    // Not a ring: the check fails, naming the secret, never the value.
    let mut bad = base.to_vec();
    bad.push((
        "CALLGATE_SECRET_CALLGATE_RESUME_KEY",
        "not-base64-CANARY-77!!",
    ));
    let (code, secrets) = secrets_check(dir.path(), &bad);
    assert_eq!(secrets["status"], "fail", "{secrets}");
    assert!(
        secrets.to_string().contains("callgate.resume-key"),
        "{secrets}"
    );
    assert!(!secrets.to_string().contains("CANARY"), "{secrets}");
    assert_eq!(code, Some(1));

    // Good: ok, and the key is not printed.
    let mut good = base.to_vec();
    good.push(("CALLGATE_SECRET_CALLGATE_RESUME_KEY", RESUME_KEY));
    let (code, secrets) = secrets_check(dir.path(), &good);
    assert_eq!(secrets["status"], "ok", "{secrets}");
    assert!(!secrets.to_string().contains(RESUME_KEY), "{secrets}");
    assert_eq!(code, Some(0));
}
