//! APP-003 criterion 10 (#215): the approval binding key,
//! `callgate.approval-key`, is needed when approvals are in use: the
//! policy can produce `ask` and `[approvals] channels` is not empty
//! (ruling 2 on #215). In code mode, a channel alone needs it too, so runs
//! stored while a policy asked stay resumable (Q4 on #280). A config without approvals keeps starting with the
//! secrets it has today (#206 ruling 4). When the key is needed and
//! missing, startup follows the journal MAC key's rules: a backend that
//! cannot store it fails with an error naming the secret and how to create
//! it. Its value is a ring of 1 to 8 lines, parsed strictly, and an error
//! names the line, never the value (ruling 3).

use std::path::Path;

use crate::support::{Run, callgate_with_env};

/// A rule that asks for every call.
const ASKS: &str = "[[rule]]\nid      = \"ask-all\"\nverdict = \"ask\"\n";

/// A rule that allows every call, and one that denies a tool: neither asks.
const NEVER_ASKS: &str = "[[rule]]\nid      = \"allow-all\"\nverdict = \"allow\"\n\n\
                          [[rule]]\nid      = \"no-delete\"\ntools   = [\"svc.delete\"]\nverdict = \"deny\"\n";

const CHANNELS: &str = "[approvals]\nchannels = [\"terminal\"]\n";

/// 32 bytes, base64: a valid one-line ring.
const APPROVAL_KEY: &str = "YXBwcm92YWwta2V5LWFwcC0wMDMtdGVzdC1rZXktMzI=";

/// The result key, which a code-mode config with approvals in use needs
/// too (JRN-004; ruling 2 on #221's testability review): 32 bytes, base64.
const RESULT_KEY: (&str, &str) = (
    "CALLGATE_SECRET_CALLGATE_RESULT_KEY",
    "cmVzdWx0LWtleS1hcHAtMDAzLXRlc3RzLTMyLWJ5dGU=",
);

/// The resume key, needed by the approval key's rule (OQ3 on #218;
/// APP-006, Q3 on #280): a one-line ring, 32 bytes, base64.
const RESUME_KEY: (&str, &str) = (
    "CALLGATE_SECRET_CALLGATE_RESUME_KEY",
    "cmVzdW1lLWtleS1hcHAtMDAzLXRlc3RzLTMyLWJ5dGU=",
);

fn write_config(dir: &Path, backend: &str, rest: &str) {
    let journal = format!("sqlite:{}", dir.join("journal.db").display());
    let config = format!(
        "version = 1\n\n[journal]\nstore = {journal:?}\n\n[secrets]\n{backend}\n\n{rest}\n"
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
        "serve started without the key:\n{}",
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

/// With approvals in use, a missing key stops `serve`, naming the secret
/// and how to create it for the backend; with the key, it starts.
#[test]
fn app_003_serve_needs_the_approval_key_when_approvals_are_in_use() {
    let dir = tempfile::tempdir().expect("dir");
    write_config(
        dir.path(),
        "backend = \"env\"",
        &format!("{CHANNELS}\n{ASKS}"),
    );
    assert_fails_naming(
        &serve(dir.path(), &[]),
        &[
            "callgate.approval-key",
            "export CALLGATE_SECRET_CALLGATE_APPROVAL_KEY=",
        ],
    );

    let run = serve(
        dir.path(),
        &[
            ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", APPROVAL_KEY),
            RESULT_KEY,
            RESUME_KEY,
        ],
    );
    assert_starts(&run);
    assert!(
        !run.stderr.contains(APPROVAL_KEY),
        "the key was printed:\n{}",
        run.stderr
    );

    // The `file` backend: a secrets file without the key.
    let file = dir.path().join("secrets.toml");
    callgate_testkit::home::write_secrets_file(&file, &[]);
    let backend = format!(
        "backend = \"file\"\nfile = {:?}",
        file.display().to_string()
    );
    write_config(dir.path(), &backend, &format!("{CHANNELS}\n{ASKS}"));
    assert_fails_naming(
        &serve(dir.path(), &[]),
        &[
            "callgate.approval-key",
            r#""callgate.approval-key" = "<base64>""#,
        ],
    );
    callgate_testkit::home::write_secrets_file(
        &file,
        &[
            ("callgate.approval-key", APPROVAL_KEY),
            ("callgate.result-key", RESULT_KEY.1),
            ("callgate.resume-key", RESUME_KEY.1),
        ],
    );
    assert_starts(&serve(dir.path(), &[]));
}

/// No approvals in use, no key needed: a policy that can ask but has no
/// channel (Phase 1's behaviour, `approval_unavailable`), in code mode and
/// in passthrough. A channel alone keeps the runs stored while a policy
/// asked resumable, so it needs the keys (the architect's answer to Q4 on
/// #280, which amends ruling 2 on #215 for this case), in every mode:
/// passthrough stores its waiting calls since #390, where the architect
/// ruled one rule for every mode.
#[test]
fn app_003_no_approval_key_is_needed_without_approvals_in_use() {
    let dir = tempfile::tempdir().expect("dir");
    write_config(dir.path(), "backend = \"env\"", ASKS);
    assert_starts(&serve(dir.path(), &[]));

    write_config(
        dir.path(),
        "backend = \"env\"",
        &format!("[expose]\nmode = \"passthrough\"\n\n{ASKS}"),
    );
    assert_starts(&serve(dir.path(), &[]));

    for expose in ["", "[expose]\nmode = \"passthrough\"\n\n"] {
        write_config(
            dir.path(),
            "backend = \"env\"",
            &format!("{expose}{CHANNELS}\n{NEVER_ASKS}"),
        );
        assert_fails_naming(&serve(dir.path(), &[]), &["callgate.approval-key"]);
        assert_starts(&serve(
            dir.path(),
            &[
                ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", APPROVAL_KEY),
                RESULT_KEY,
                RESUME_KEY,
            ],
        ));
    }
}

/// A key value that is not a ring stops `serve`: the error names the secret
/// and the line, and never quotes the value.
#[test]
fn app_003_a_bad_approval_key_names_the_line_never_the_value() {
    let dir = tempfile::tempdir().expect("dir");
    write_config(
        dir.path(),
        "backend = \"env\"",
        &format!("{CHANNELS}\n{ASKS}"),
    );
    let second_bad = format!("{APPROVAL_KEY}\nnot-a-key-CANARY-77");
    for (value, line) in [
        ("not-base64-CANARY-77!!", "line 1"),
        (second_bad.as_str(), "line 2"),
    ] {
        let run = serve(
            dir.path(),
            &[("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", value)],
        );
        assert_fails_naming(&run, &["callgate.approval-key", line]);
        assert!(
            !run.stderr.contains("CANARY"),
            "the error quotes the value:\n{}",
            run.stderr
        );
    }
}

/// Ruling 3 on #215, at startup: an expired signing (first) line, or a key
/// repeated in the ring, stops `serve`, naming the secret and the line; an
/// expired verify-only line is kept, with one `warn` naming its key id,
/// and `serve` starts.
#[test]
fn app_003_the_approval_key_ring_is_checked_at_startup() {
    const OTHER_KEY: &str = "b3RoZXIta2V5LWFwcC0wMDMtdGVzdC1yaW5nLTMyYnk=";
    let dir = tempfile::tempdir().expect("dir");
    write_config(
        dir.path(),
        "backend = \"env\"",
        &format!("{CHANNELS}\n{ASKS}"),
    );
    let key = |value: &str| {
        serve(
            dir.path(),
            &[
                ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", value),
                RESULT_KEY,
                RESUME_KEY,
            ],
        )
    };

    let expired_signing = format!("{APPROVAL_KEY} 2020-01-01T00:00:00Z\n{OTHER_KEY}");
    assert_fails_naming(&key(&expired_signing), &["callgate.approval-key", "line 1"]);

    let repeated = format!("{APPROVAL_KEY}\n{APPROVAL_KEY} 2099-01-01T00:00:00Z");
    assert_fails_naming(&key(&repeated), &["callgate.approval-key", "line 2"]);

    let retired = format!("{APPROVAL_KEY}\n{OTHER_KEY} 2020-01-01T00:00:00Z");
    let run = key(&retired);
    assert_starts(&run);
    let warnings: Vec<&str> = run
        .stderr
        .lines()
        .filter(|line| line.contains("WARN") && line.contains("callgate.approval-key"))
        .collect();
    assert_eq!(
        warnings.len(),
        1,
        "one warn for the retired key:\n{}",
        run.stderr
    );
    for value in [APPROVAL_KEY, OTHER_KEY] {
        assert!(
            !run.stderr.contains(value),
            "a key was printed:\n{}",
            run.stderr
        );
    }
}
