//! DX-001 (part): `callgate check [FILE]` validates a `callgate.toml`.
//!
//! Contract (answers on issue #10):
//!
//! - Exit codes: 0 valid, 1 the file is not a valid config (including missing,
//!   unreadable, too large, not UTF-8, empty), 2 usage error.
//! - Without a FILE argument, `check` reads `./callgate.toml`.
//! - Valid: one line naming the file on stdout, nothing on stderr.
//! - Invalid: nothing on stdout; stderr names the file as given on the command
//!   line, the position as `<file>:<line>:<column>`, and the key, with a hint.
//!   The exact text is pinned by insta snapshots in `snapshots/`.
//! - Schema: one top-level `version = 1`; a server has exactly one of `command`
//!   and `url`; labels are `[[label]]` entries (`tools`, `add`, optional `when`);
//!   tool patterns are `*` or `<server>.<tool>`; enum fields are strings.
//! - Input is bounded: files over 1 MiB are refused without reading them whole.
//! - `check` never resolves secrets, starts servers or opens connections.
//!
//! Fixtures live in `tests/fixtures/check/{valid,invalid}`. Each invalid fixture
//! has exactly one error, described in its first line.

use std::net::TcpListener;
use std::path::Path;

use crate::support::{
    assert_invalid, assert_mentions, assert_valid, assert_valid_with_label_warnings,
    assert_valid_with_warnings_saying, callgate, check_fixture, fixture_dir, names_position,
};

const MIB: usize = 1024 * 1024;

const MINIMAL: &str = "version = 1\n\n[server.echo]\ncommand = \"echo-mcp-server\"\n";

fn write(dir: &Path, name: &str, contents: impl AsRef<[u8]>) {
    std::fs::write(dir.join(name), contents).expect("write fixture");
}

/// The minimal config padded with a comment to exactly `size` bytes.
fn config_of_size(size: usize) -> String {
    let padding = size - MINIMAL.len() - "#\n".len();
    format!("{MINIMAL}#{}\n", "x".repeat(padding))
}

// --- valid configs ---------------------------------------------------------------

#[test]
fn dx_001_check_accepts_full_example() {
    // The `callgate.toml` example from docs/architecture/interface.md, verbatim.
    // Its preset has no effect before Phase 2, which `check` warns about
    // (#149).
    // So do `direct`, [approvals] and `[[label]]` (the rulings on #177).
    // Its `trust_annotations = false` is the default and gives none (#191).
    assert_valid_with_warnings_saying(
        &check_fixture("valid", "full.toml"),
        "full.toml",
        &[
            (
                "full.toml",
                29,
                "`[[label]]` has no effect on decisions until GAT-003",
            ),
            (
                "full.toml",
                20,
                "`direct` in [expose] has no effect until EXP-004",
            ),
            ("full.toml", 50, "`no-trifecta` has no effect yet"),
            (
                "full.toml",
                54,
                "`channels` in [approvals] has no effect until APP-005",
            ),
            (
                "full.toml",
                55,
                "`timeout` in [approvals] has no effect until APP-005",
            ),
        ],
    );
}

#[test]
fn dx_001_check_accepts_minimal_config() {
    assert_valid(&check_fixture("valid", "minimal.toml"), "minimal.toml");
}

#[test]
fn dx_001_check_accepts_policy_example() {
    // The policy example from docs/architecture/gate.md, verbatim, plus its
    // servers. Its label and taint conditions load, with a fail-closed
    // warning each (#31): `read-anything`, `no-public-after-untrusted`,
    // `never-delete-prod`. Its preset warns that it has no effect yet (#149).
    assert_valid_with_warnings_saying(
        &check_fixture("valid", "policy.toml"),
        "policy.toml",
        &[
            ("policy.toml", 12, "`no-trifecta` has no effect yet"),
            ("policy.toml", 17, "fail-closed"),
            ("policy.toml", 28, "fail-closed"),
            ("policy.toml", 35, "fail-closed"),
            // Denial limits have no effect yet either (the ruling on #177).
            (
                "policy.toml",
                40,
                "`denials_per_run` in [limits] has no effect until APP-008",
            ),
            (
                "policy.toml",
                41,
                "`denials_per_conversation` in [limits] has no effect until APP-008",
            ),
        ],
    );
}

#[test]
fn dx_001_check_accepts_labels() {
    // [[label]] with and without `when`, and custom label names. Labels
    // have no effect on decisions yet, which `check` warns about (#177).
    assert_valid_with_label_warnings(&check_fixture("valid", "labels.toml"), "labels.toml");
}

#[test]
fn dx_001_check_without_a_file_checks_callgate_toml() {
    let dir = tempfile::tempdir().expect("temporary directory");
    write(dir.path(), "callgate.toml", MINIMAL);

    assert_valid(&callgate(dir.path(), &["check"]), "callgate.toml");
}

#[test]
fn dx_001_check_accepts_file_of_exactly_1_mib() {
    let dir = tempfile::tempdir().expect("temporary directory");
    write(dir.path(), "callgate.toml", config_of_size(MIB));

    assert_valid(
        &callgate(dir.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

#[test]
fn dx_001_check_does_not_resolve_secrets() {
    // None of these secrets exists: the environment is empty and the home
    // directory is new. `check` validates references, it does not resolve them.
    let dir = tempfile::tempdir().expect("temporary directory");
    write(
        dir.path(),
        "callgate.toml",
        r#"version = 1

[server.github]
command = "github-mcp-server"
env     = { GITHUB_TOKEN = "secret:github-readonly", OTHER = "secret:not-set-anywhere" }

[server.admax]
url  = "https://admax.example/mcp"
auth = "secret:admax-ops"
"#,
    );

    assert_valid(
        &callgate(dir.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

#[cfg(unix)]
#[test]
fn dx_001_check_does_not_start_servers() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let marker = dir.path().join("server-started");
    write(
        dir.path(),
        "callgate.toml",
        format!(
            "version = 1\n\n[server.probe]\ncommand = \"/bin/sh\"\nargs    = [\"-c\", \"touch '{}'\"]\n",
            marker.display()
        ),
    );

    let result = callgate(dir.path(), &["check", "callgate.toml"]);

    assert_valid(&result, "callgate.toml");
    assert!(
        !marker.exists(),
        "`callgate check` started the server command"
    );
}

#[test]
fn dx_001_check_does_not_connect_to_servers() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a local port");
    let port = listener.local_addr().expect("local address").port();
    let dir = tempfile::tempdir().expect("temporary directory");
    write(
        dir.path(),
        "callgate.toml",
        format!("version = 1\n\n[server.probe]\nurl = \"http://127.0.0.1:{port}/mcp\"\n"),
    );

    let result = callgate(dir.path(), &["check", "callgate.toml"]);

    assert_valid(&result, "callgate.toml");
    // A completed connect() is in the accept queue by the time the process exits.
    listener
        .set_nonblocking(true)
        .expect("non-blocking listener");
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok((_, peer)) => panic!("`callgate check` connected to the server url (from {peer})"),
        Err(e) => panic!("accept failed: {e}"),
    }
}

// --- invalid configs -----------------------------------------------------------------

#[test]
fn dx_001_check_unknown_key_is_error() {
    let result = check_fixture("invalid", "unknown-key.toml");

    assert_invalid(&result, "unknown-key.toml", Some(6));
    assert_mentions(&result.stderr, &["arg", "args"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_unknown_table_is_error() {
    let result = check_fixture("invalid", "unknown-table.toml");

    assert_invalid(&result, "unknown-table.toml", Some(7));
    assert_mentions(&result.stderr, &["servers", "server"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_wrong_type_is_error() {
    let result = check_fixture("invalid", "wrong-type.toml");

    assert_invalid(&result, "wrong-type.toml", Some(6));
    assert_mentions(&result.stderr, &["args", "array"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_server_without_command_or_url_is_error() {
    let result = check_fixture("invalid", "server-without-command-or-url.toml");

    assert_invalid(&result, "server-without-command-or-url.toml", Some(4));
    assert_mentions(&result.stderr, &["github", "command", "url"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_rule_without_verdict_is_error() {
    let result = check_fixture("invalid", "rule-without-verdict.toml");

    assert_invalid(&result, "rule-without-verdict.toml", Some(7));
    assert_mentions(&result.stderr, &["verdict"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_duplicate_server_is_error() {
    let result = check_fixture("invalid", "duplicate-server.toml");

    assert_invalid(&result, "duplicate-server.toml", Some(7));
    assert_mentions(&result.stderr, &["github"]);
    assert!(
        result.stderr.to_lowercase().contains("duplicate"),
        "{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_unknown_verdict_is_error() {
    let result = check_fixture("invalid", "unknown-verdict.toml");

    assert_invalid(&result, "unknown-verdict.toml", Some(10));
    // Names the key and the bad value, and lists the verdicts that exist.
    assert_mentions(
        &result.stderr,
        &["verdict", "maybe", "allow", "ask", "deny"],
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_invalid_tool_pattern_is_error() {
    let result = check_fixture("invalid", "invalid-tool-pattern.toml");

    assert_invalid(&result, "invalid-tool-pattern.toml", Some(9));
    assert_mentions(&result.stderr, &["tools", "github.[issues"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_empty_tool_pattern_is_error() {
    let result = check_fixture("invalid", "empty-tool-pattern.toml");

    assert_invalid(&result, "empty-tool-pattern.toml", Some(9));
    assert_mentions(&result.stderr, &["tools"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_toml_syntax_error_is_error() {
    let result = check_fixture("invalid", "toml-syntax-error.toml");

    assert_invalid(&result, "toml-syntax-error.toml", Some(4));
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_table_form_is_error() {
    let result = check_fixture("invalid", "label-table-form.toml");

    assert_invalid(&result, "label-table-form.toml", Some(7));
    // Points to the form that is valid.
    assert!(result.stderr.contains("[[label]]"), "{}", result.stderr);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_without_add_is_error() {
    let result = check_fixture("invalid", "label-without-add.toml");

    assert_invalid(&result, "label-without-add.toml", Some(7));
    assert_mentions(&result.stderr, &["add"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_without_tools_is_error() {
    let result = check_fixture("invalid", "label-without-tools.toml");

    assert_invalid(&result, "label-without-tools.toml", Some(7));
    assert_mentions(&result.stderr, &["tools"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_empty_add_without_when_means_no_labels() {
    // #10 third addendum: an unconditional entry may say "this tool has no labels".
    let result = check_text(&config_with(
        "[[label]]\ntools = [\"github.get_issue\"]\nadd   = []\n",
    ));

    assert_valid_with_label_warnings(&result, "callgate.toml");
}

#[test]
fn dx_001_check_label_empty_add_with_when_is_error() {
    let result = check_fixture("invalid", "label-empty-add-with-when.toml");

    assert_invalid(&result, "label-empty-add-with-when.toml", Some(10));
    assert_mentions(&result.stderr, &["add", "when"]);
    // Says that a conditional entry must add at least one label.
    let message = result.stderr.to_lowercase();
    assert!(
        message.contains("at least one") || message.contains("non-empty"),
        "{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_empty_add_without_when_still_needs_tools() {
    let result = check_text(&config_with("[[label]]\nadd = []\n"));

    assert_invalid(&result, "callgate.toml", Some(6));
    assert_mentions(&result.stderr, &["tools"]);
}

#[test]
fn dx_001_check_label_bad_name_is_error() {
    let result = check_fixture("invalid", "label-bad-name.toml");

    assert_invalid(&result, "label-bad-name.toml", Some(9));
    assert_mentions(&result.stderr, &["Untrusted"]);
    insta::assert_snapshot!(result.stderr);
}

const BUILT_IN_LABELS: [&str; 6] = [
    "untrusted",
    "private",
    "write",
    "egress",
    "public",
    "destructive",
];

#[test]
fn dx_001_check_label_names_follow_the_pattern() {
    // ^[a-z][a-z0-9_-]{0,31}$
    let valid = [
        "untrusted",
        "finance",
        "a",
        "team_ops-2",
        &format!("a{}", "b".repeat(31)),
    ];
    let invalid = [
        "",
        "Private",
        "Finance",
        "1x",
        "1st",
        "_x",
        "-x",
        "has space",
        "dot.ted",
        &format!("a{}", "b".repeat(32)),
    ];
    let mut wrong = Vec::new();
    for (name, should_pass) in valid
        .iter()
        .map(|n| (n, true))
        .chain(invalid.iter().map(|n| (n, false)))
    {
        // Custom names must be declared; the built-in ones must not be.
        let kinds = if BUILT_IN_LABELS.contains(name) {
            String::new()
        } else {
            format!("[label_kinds]\nsources = [{name:?}]\n\n")
        };
        let dir = tempfile::tempdir().expect("temporary directory");
        write(
            dir.path(),
            "callgate.toml",
            format!(
                "version = 1\n\n{kinds}[server.github]\ncommand = \"g\"\n\n[[label]]\ntools = [\"github.x\"]\nadd   = [{name:?}]\n"
            ),
        );
        let result = callgate(dir.path(), &["check", "callgate.toml"]);
        let passed = result.code == Some(0);
        if passed != should_pass || (!passed && result.code != Some(1)) {
            wrong.push(format!(
                "{name:?}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "label names judged wrongly:\n{}",
        wrong.join("\n")
    );
}

/// A config with one server and `body` appended from line 6 on.
fn config_with(body: &str) -> String {
    format!("version = 1\n\n[server.github]\ncommand = \"g\"\n\n{body}")
}

/// Runs `check` on `contents` written as `callgate.toml` in a new directory.
fn check_text(contents: &str) -> crate::support::Run {
    let dir = tempfile::tempdir().expect("temporary directory");
    write(dir.path(), "callgate.toml", contents);
    callgate(dir.path(), &["check", "callgate.toml"])
}

#[test]
fn dx_001_check_label_empty_tools_is_error() {
    let result = check_text(&config_with(
        "[[label]]\ntools = []\nadd   = [\"untrusted\"]\n",
    ));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert_mentions(&result.stderr, &["tools"]);
}

#[test]
fn dx_001_check_label_unknown_key_is_error() {
    let result = check_text(&config_with(
        "[[label]]\ntools  = [\"github.x\"]\nadd    = [\"untrusted\"]\nremove = [\"private\"]\n",
    ));

    assert_invalid(&result, "callgate.toml", Some(9));
    assert_mentions(&result.stderr, &["remove"]);
}

#[test]
fn dx_001_check_label_when_must_be_a_string() {
    let result = check_text(&config_with(
        "[[label]]\ntools = [\"github.x\"]\nadd   = [\"untrusted\"]\nwhen  = true\n",
    ));

    assert_invalid(&result, "callgate.toml", Some(9));
    assert_mentions(&result.stderr, &["when", "string"]);
}

#[test]
fn dx_001_check_version_must_be_the_integer_1() {
    let result = check_text("version = \"1\"\n\n[server.github]\ncommand = \"g\"\n");

    assert_invalid(&result, "callgate.toml", Some(1));
    assert_mentions(&result.stderr, &["version"]);
}

#[test]
fn dx_001_check_rule_unless_is_not_in_0_0_1() {
    // gate.md mentions `unless`; it arrives in Phase 1 and is an unknown key until then.
    let result = check_text(&config_with(
        "[[rule]]\nid      = \"r\"\nverdict = \"deny\"\nunless  = 'args.owner == \"acme\"'\n",
    ));

    assert_invalid(&result, "callgate.toml", Some(9));
    assert_mentions(&result.stderr, &["unless"]);
}

#[test]
fn dx_001_check_pattern_errors_name_the_empty_part() {
    for (pattern, part) in [("github.", "tool part"), (".x", "server part")] {
        let result = check_text(&config_with_rule_pattern(pattern));

        assert_invalid(&result, "callgate.toml", Some(9));
        let message = result.stderr.to_lowercase();
        assert!(
            message.contains(part) && message.contains("empty"),
            "{pattern:?}: the message says the {part} is empty:\n{}",
            result.stderr
        );
    }
}

#[test]
fn dx_001_check_expose_direct_takes_tool_patterns() {
    let valid = check_text(&config_with(
        "[expose]\nmode   = \"code\"\ndirect = [\"github.get_issue\", \"github.list_*\"]\n",
    ));
    let invalid = check_text(&config_with(
        "[expose]\nmode   = \"code\"\ndirect = [\"github.\"]\n",
    ));

    // Valid, with the warning that it has no effect yet (the ruling on #177).
    assert_valid_with_warnings_saying(
        &valid,
        "callgate.toml",
        &[(
            "callgate.toml",
            8,
            "`direct` in [expose] has no effect until EXP-004",
        )],
    );
    assert_invalid(&invalid, "callgate.toml", Some(8));
    assert_mentions(&invalid.stderr, &["direct"]);
}

#[test]
fn dx_001_check_enum_fields_must_be_strings() {
    for (body, key) in [
        ("[execute]\ntier = 0\n", "tier"),
        ("[execute]\nlanguage = 3\n", "language"),
        ("[expose]\nmode = true\n", "mode"),
    ] {
        let result = check_text(&config_with(body));

        assert_invalid(&result, "callgate.toml", Some(7));
        assert_mentions(&result.stderr, &[key, "string"]);
    }
}

/// #182: `tier` is `auto`, `0`, `1` or `2` and `language` is `python`
/// (interface.md); any other value is refused at its line, naming the
/// values there are. `auto` and `0`, and `python`, load as they are.
#[test]
fn dx_001_check_execute_tier_and_language_take_known_values() {
    for body in [
        "[execute]\ntier = \"auto\"\n",
        "[execute]\ntier = \"0\"\n",
        "[execute]\nlanguage = \"python\"\n",
    ] {
        assert_valid(&check_text(&config_with(body)), "callgate.toml");
    }
    for (body, key, values) in [
        (
            "[execute]\ntier = \"banana\"\n",
            "tier",
            &["auto", "0", "1", "2"][..],
        ),
        (
            "[execute]\ntier = \"3\"\n",
            "tier",
            &["auto", "0", "1", "2"][..],
        ),
        (
            "[execute]\ntier = \"\"\n",
            "tier",
            &["auto", "0", "1", "2"][..],
        ),
        (
            "[execute]\nlanguage = \"javascript\"\n",
            "language",
            &["python"][..],
        ),
        (
            "[execute]\nlanguage = \"Python\"\n",
            "language",
            &["python"][..],
        ),
    ] {
        let result = check_text(&config_with(body));

        assert_invalid(&result, "callgate.toml", Some(7));
        assert_mentions(&result.stderr, &[key]);
        for value in values {
            assert!(
                result.stderr.contains(&format!("`{value}`")),
                "{body:?}: `{value}` is not named:\n{}",
                result.stderr
            );
        }
    }
}

/// The ruling on #177: each key `check` accepts that has no effect in this
/// phase loads with one warning, at its line, naming the requirement and
/// the phase it waits for.
#[test]
fn dx_001_check_warns_for_each_key_with_no_effect_yet() {
    let body = "[expose]\nmode   = \"code\"\ndirect = [\"github.get_issue\"]\n\n\
                [taint]\nconversation_ttl = \"24h\"\n\n\
                [limits]\ndenials_per_run = 3\ndenials_per_conversation = 5\n\n\
                [approvals]\nchannels = [\"terminal\"]\ntimeout  = \"10m\"\n\n\
                [telemetry]\notlp_endpoint = \"http://127.0.0.1:4317\"\n";

    let result = check_text(&config_with(body));

    assert_valid_with_warnings_saying(
        &result,
        "callgate.toml",
        &[
            (
                "callgate.toml",
                8,
                "`direct` in [expose] has no effect until EXP-004 (Phase 2)",
            ),
            (
                "callgate.toml",
                11,
                "`conversation_ttl` in [taint] has no effect until GAT-005 (Phase 2)",
            ),
            (
                "callgate.toml",
                14,
                "`denials_per_run` in [limits] has no effect until APP-008 (Phase 2)",
            ),
            (
                "callgate.toml",
                15,
                "`denials_per_conversation` in [limits] has no effect until APP-008 (Phase 2)",
            ),
            (
                "callgate.toml",
                18,
                "`channels` in [approvals] has no effect until APP-005 (Phase 2)",
            ),
            (
                "callgate.toml",
                19,
                "`timeout` in [approvals] has no effect until APP-005 (Phase 2)",
            ),
            (
                "callgate.toml",
                22,
                "`otlp_endpoint` in [telemetry] has no effect until JRN-006 (Phase 2)",
            ),
        ],
    );
    let said = "it is accepted so configs written for later phases still load";
    assert_eq!(result.stderr.matches(said).count(), 7, "{}", result.stderr);
}

/// The ruling on #177 (the tester's question): `[[label]]`, `[label_kinds]`
/// and `trust_annotations` shape only what `callgate tools` shows until
/// GAT-003, so each warns that it has no effect on decisions yet, at its
/// line, in the main file and in an included one.
#[test]
fn dx_001_check_warns_that_labels_have_no_effect_on_decisions_yet() {
    let dir = tempfile::tempdir().expect("temporary directory");
    write(
        dir.path(),
        "callgate.toml",
        "version = 1\ninclude = [\"labels.toml\"]\n\n[server.github]\ncommand = \"g\"\n\
         trust_annotations = true\n\n[label_kinds]\nsinks = [\"webhook\"]\n\n[[label]]\n\
         tools = [\"github.create_issue\"]\nadd = [\"webhook\"]\n",
    );
    write(
        dir.path(),
        "labels.toml",
        "[[label]]\ntools = [\"github.list_issues\"]\nadd = [\"private\"]\n",
    );

    let result = callgate(dir.path(), &["check", "callgate.toml"]);

    let said = "has no effect on decisions until GAT-003 (Phase 2); `callgate tools` shows the \
                labels it would give";
    let trust = format!("`trust_annotations` in [server.github] {said}");
    let kinds = format!("`[label_kinds]` {said}");
    let label = format!("`[[label]]` {said}");
    assert_valid_with_warnings_saying(
        &result,
        "callgate.toml",
        &[
            ("callgate.toml", 6, &trust),
            ("callgate.toml", 8, &kinds),
            ("callgate.toml", 11, &label),
            ("labels.toml", 1, &label),
        ],
    );
}

/// The tester's look at `b119dd6` (#184): each server's `trust_annotations`
/// is a key of its own, so each gets its warning, naming its server; the
/// full example has only one such server.
#[test]
fn dx_001_check_warns_for_trust_annotations_on_each_server() {
    let result = check_text(
        "version = 1\n\n[server.github]\ncommand = \"g\"\ntrust_annotations = true\n\n\
         [server.linear]\ncommand = \"l\"\ntrust_annotations = true\n",
    );

    let said = "has no effect on decisions until GAT-003 (Phase 2)";
    let github = format!("`trust_annotations` in [server.github] {said}");
    let linear = format!("`trust_annotations` in [server.linear] {said}");
    assert_valid_with_warnings_saying(
        &result,
        "callgate.toml",
        &[("callgate.toml", 5, &github), ("callgate.toml", 9, &linear)],
    );
}

/// The architect on #191: `trust_annotations = false` is the default, so it
/// gives no warning; only `true` on a server does.
#[test]
fn dx_001_check_trust_annotations_false_gives_no_warning() {
    let result = check_text(
        "version = 1\n\n[server.github]\ncommand = \"g\"\ntrust_annotations = false\n\n\
         [server.linear]\ncommand = \"l\"\ntrust_annotations = true\n",
    );

    let linear = "`trust_annotations` in [server.linear] has no effect on decisions until GAT-003 \
                  (Phase 2)";
    assert_valid_with_warnings_saying(&result, "callgate.toml", &[("callgate.toml", 9, linear)]);
}

/// The ruling on #182: a `tier` of `1` or `2` loads with a warning that it
/// has no effect yet; `auto` and `0` give none (above).
#[test]
fn dx_001_check_warns_that_tier_1_and_2_have_no_effect_yet() {
    for (tier, requirement) in [("1", "EXE-008"), ("2", "EXE-011")] {
        let said =
            format!("`tier = \"{tier}\"` in [execute] has no effect until {requirement} (Phase 5)");

        let result = check_text(&config_with(&format!("[execute]\ntier = \"{tier}\"\n")));

        assert_valid_with_warnings_saying(&result, "callgate.toml", &[("callgate.toml", 7, &said)]);
    }
}

/// The ruling on #177: an empty `otlp_endpoint` is off, so it is not a
/// setting waiting for its feature, and gives no warning.
#[test]
fn dx_001_check_an_empty_otlp_endpoint_gives_no_warning() {
    let result = check_text(&config_with("[telemetry]\notlp_endpoint = \"\"\n"));

    assert_valid(&result, "callgate.toml");
}

/// The ruling on #177: `timeout` in [approvals] is a duration like every
/// other, checked by the same parser: a positive whole number with a unit,
/// no leading zero, within its bounds (1s to 30d, no `ms`).
#[test]
fn dx_001_check_approvals_timeout_is_a_bounded_duration() {
    for bad in ["0s", "010m", "10", "1.5h", "500ms", "31d", "-1m"] {
        let result = check_text(&config_with(&format!("[approvals]\ntimeout = \"{bad}\"\n")));

        assert_invalid(&result, "callgate.toml", Some(7));
        assert_mentions(&result.stderr, &["timeout"]);
    }
}

/// The ruling on #177, review: `timeout` in [approvals] takes 1s to 30d,
/// whatever unit names the bound. The test above refuses values far
/// outside; this one holds both ends, so a narrower range fails too.
#[test]
fn dx_001_check_approvals_timeout_takes_1s_to_30d() {
    for good in ["1s", "59s", "30d", "720h", "43200m", "2592000s"] {
        let result = check_text(&config_with(&format!(
            "[approvals]\ntimeout = \"{good}\"\n"
        )));

        assert_valid_with_warnings_saying(
            &result,
            "callgate.toml",
            &[(
                "callgate.toml",
                7,
                "`timeout` in [approvals] has no effect until APP-005 (Phase 2)",
            )],
        );
    }
    for bad in ["721h", "43201m", "2592001s"] {
        let result = check_text(&config_with(&format!("[approvals]\ntimeout = \"{bad}\"\n")));

        assert_invalid(&result, "callgate.toml", Some(7));
        assert_mentions(&result.stderr, &["timeout"]);
    }
}

#[test]
fn dx_001_check_prints_at_most_50_errors() {
    let unknown = |count: usize| {
        let keys: String = (0..count).map(|i| format!("unknown_{i} = 1\n")).collect();
        format!("version = 1\n\n[server.github]\ncommand = \"g\"\n{keys}")
    };
    let errors = |stderr: &str| {
        stderr
            .lines()
            .filter(|line| line.starts_with("callgate.toml:") && line.contains(": error:"))
            .count()
    };

    let many = check_text(&unknown(53));
    let fifty = check_text(&unknown(50));

    assert_invalid(&many, "callgate.toml", Some(5));
    assert_eq!(errors(&many.stderr), 50, "{}", many.stderr);
    assert!(many.stderr.contains("and 3 more"), "{}", many.stderr);
    assert_invalid(&fifty, "callgate.toml", Some(5));
    assert_eq!(errors(&fifty.stderr), 50, "{}", fifty.stderr);
    assert!(!fifty.stderr.contains("more"), "{}", fifty.stderr);
}

// --- [label_kinds]: custom labels declared as sources or sinks (#10 addendum) ------

#[test]
fn dx_001_check_label_kinds_accepts_declared_custom_labels() {
    assert_valid_with_label_warnings(
        &check_fixture("valid", "label-kinds.toml"),
        "label-kinds.toml",
    );
}

#[test]
fn dx_001_check_label_kinds_undeclared_custom_label_is_error() {
    let result = check_fixture("invalid", "label-kinds-undeclared.toml");

    // The entry (line 7) or its `add` (line 9) is a fair position.
    assert_invalid(&result, "label-kinds-undeclared.toml", None);
    assert!(
        [7, 9].iter().any(|line| names_position(
            &result.stderr,
            "label-kinds-undeclared.toml",
            *line
        )),
        "no position on line 7 or 9:\n{}",
        result.stderr
    );
    // Names the label and shows the fix.
    assert_mentions(&result.stderr, &["finance", "label_kinds"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_kinds_built_in_redeclared_is_error() {
    let result = check_fixture("invalid", "label-kinds-builtin.toml");

    assert_invalid(&result, "label-kinds-builtin.toml", Some(8));
    assert_mentions(&result.stderr, &["untrusted"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_kinds_same_name_in_both_lists_is_error() {
    let result = check_fixture("invalid", "label-kinds-both.toml");

    assert_invalid(&result, "label-kinds-both.toml", None);
    assert!(
        [8, 9]
            .iter()
            .any(|line| names_position(&result.stderr, "label-kinds-both.toml", *line)),
        "no position on line 8 or 9:\n{}",
        result.stderr
    );
    assert_mentions(&result.stderr, &["finance", "sources", "sinks"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_kinds_duplicate_is_error() {
    let result = check_fixture("invalid", "label-kinds-duplicate.toml");

    assert_invalid(&result, "label-kinds-duplicate.toml", Some(8));
    assert_mentions(&result.stderr, &["finance"]);
    assert!(
        result.stderr.to_lowercase().contains("duplicate")
            || result.stderr.to_lowercase().contains("twice"),
        "{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_kinds_bad_name_is_error() {
    let result = check_fixture("invalid", "label-kinds-bad-name.toml");

    assert_invalid(&result, "label-kinds-bad-name.toml", Some(8));
    assert_mentions(&result.stderr, &["Finance"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_kinds_unknown_key_is_error() {
    let result = check_fixture("invalid", "label-kinds-unknown-key.toml");

    assert_invalid(&result, "label-kinds-unknown-key.toml", Some(8));
    assert_mentions(&result.stderr, &["source", "sources"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_label_kinds_lists_must_be_arrays_of_strings() {
    for (body, key) in [
        ("[label_kinds]\nsources = \"finance\"\n", "sources"),
        ("[label_kinds]\nsinks = [1]\n", "sinks"),
        ("label_kinds = [\"finance\"]\n", "label_kinds"),
    ] {
        let result = check_text(&format!(
            "version = 1\n\n[server.github]\ncommand = \"g\"\n\n{body}"
        ));

        assert_invalid(&result, "callgate.toml", None);
        assert_mentions(&result.stderr, &[key]);
    }
}

#[test]
fn dx_001_check_label_kinds_typo_of_a_built_in_is_caught() {
    // `egres` would otherwise pass as a custom label, and the tool would miss
    // the egress sink the operator meant.
    let result = check_text(&config_with(
        "[[label]]\ntools = [\"github.send\"]\nadd   = [\"egres\"]\n",
    ));

    assert_invalid(&result, "callgate.toml", None);
    assert_mentions(&result.stderr, &["egres"]);
}

// --- [taint]: conversation taint lifetime (#10 second addendum) ---------------------

/// `[taint]` with one `conversation_ttl` value; the value is on line 7.
fn config_with_ttl(value: &str) -> String {
    config_with(&format!("[taint]\nconversation_ttl = {value}\n"))
}

#[test]
fn dx_001_check_taint_accepts_ttls_from_1m_to_30d() {
    let mut wrong = Vec::new();
    for ttl in ["1m", "60s", "90m", "24h", "30d", "720h", "43200m"] {
        let result = check_text(&config_with_ttl(&format!("{ttl:?}")));
        if result.code != Some(0) {
            wrong.push(format!(
                "{ttl:?}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "valid TTLs rejected:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn dx_001_check_taint_rejects_bad_ttls() {
    let mut wrong = Vec::new();
    for ttl in [
        "0h", "0m", "59s", "30s", "31d", "721h", "43201m", "24", "1w", "24 h", "01h", "", "-1h",
        "1.5h", "24H",
    ] {
        let result = check_text(&config_with_ttl(&format!("{ttl:?}")));
        let reported = result.code == Some(1)
            && crate::support::names_position(&result.stderr, "callgate.toml", 7)
            && crate::support::mentions(&result.stderr, "conversation_ttl");
        if !reported {
            wrong.push(format!(
                "{ttl:?}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "bad TTLs not reported at line 7:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn dx_001_check_taint_ttl_over_30_days_is_error() {
    let result = check_text(&config_with_ttl("\"31d\""));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert_mentions(&result.stderr, &["conversation_ttl", "31d"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_taint_ttl_must_be_a_string() {
    let result = check_text(&config_with_ttl("24"));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert_mentions(&result.stderr, &["conversation_ttl", "string"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_taint_unknown_key_is_error() {
    let result = check_text(&config_with("[taint]\nconversation_tll = \"24h\"\n"));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert_mentions(&result.stderr, &["conversation_tll", "conversation_ttl"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_taint_must_be_a_table() {
    let result = check_text(&config_with("taint = \"24h\"\n"));

    assert_invalid(&result, "callgate.toml", Some(6));
    assert_mentions(&result.stderr, &["taint"]);
}

#[test]
fn dx_001_check_taint_is_optional_and_may_be_empty() {
    assert_valid(&check_text(&config_with("[taint]\n")), "callgate.toml");
}

// --- include = [...]: labels and rules in separate files (#10 fourth addendum) ----

/// Invalid, positioned on one of `lines` of `file` (an entry's header or its key).
#[track_caller]
fn assert_invalid_on_one_of(result: &crate::support::Run, file: &str, lines: &[u32]) {
    assert_invalid(result, file, None);
    assert!(
        lines
            .iter()
            .any(|line| names_position(&result.stderr, file, *line)),
        "no position in {file} on lines {lines:?}:\n{}",
        result.stderr
    );
}

/// Writes `files` (path relative to `dir`, contents) and returns the directory.
fn write_tree(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("temporary directory");
    for (path, contents) in files {
        let path = dir.path().join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("create directories");
        std::fs::write(path, contents).expect("write");
    }
    dir
}

/// A main file with `include` on line 2 and one server.
fn main_with_include(include: &str) -> String {
    format!("version = 1\ninclude = {include}\n\n[server.shop]\ncommand = \"shop-mcp-server\"\n")
}

fn check_tree(files: &[(&str, &str)]) -> crate::support::Run {
    let dir = write_tree(files);
    callgate(dir.path(), &["check", "callgate.toml"])
}

const LABELS: &str = r#"[label_kinds]
sources = ["customer_message"]

[[label]]
tools = ["shop.inbox_read_conversation"]
add   = ["untrusted", "customer_message"]

[[label]]
tools = ["shop.orders_list"]
add   = ["private"]
"#;

const POLICY: &str = r#"[[rule]]
id      = "shop-reads"
tools   = ["shop.*"]
when    = 'tool.sinks.size() == 0'
verdict = "allow"

[[rule]]
id      = "shop-replies"
tools   = ["shop.inbox_send_reply"]
verdict = "ask"
"#;

#[test]
fn dx_001_check_include_accepts_a_split_config() {
    let result = check_tree(&[
        (
            "callgate.toml",
            &main_with_include(r#"["labels/shop.toml", "policy/shop.toml"]"#),
        ),
        ("labels/shop.toml", LABELS),
        ("policy/shop.toml", POLICY),
    ]);

    // `shop-reads` uses labels, so it loads with a fail-closed warning (#31),
    // reported in the included file.
    // Plus the label settings' warnings (the ruling on #177).
    assert_valid_with_warnings_saying(
        &result,
        "callgate.toml",
        &[
            ("policy/shop.toml", 4, "fail-closed"),
            (
                "labels/shop.toml",
                1,
                "`[label_kinds]` has no effect on decisions",
            ),
            (
                "labels/shop.toml",
                4,
                "`[[label]]` has no effect on decisions",
            ),
        ],
    );
    // The two rules from the included policy count as the config's rules.
    assert!(result.stdout.contains("2 rules"), "{}", result.stdout);
}

#[test]
fn dx_001_check_include_paths_are_relative_to_the_main_file() {
    let dir = write_tree(&[
        (
            "conf/callgate.toml",
            &main_with_include(r#"["labels/shop.toml", "policy/shop.toml"]"#),
        ),
        ("conf/labels/shop.toml", LABELS),
        ("conf/policy/shop.toml", POLICY),
    ]);

    // Run from the parent directory, not the main file's directory.
    let result = callgate(dir.path(), &["check", "conf/callgate.toml"]);

    // Plus the label settings' warnings (the ruling on #177).
    assert_valid_with_warnings_saying(
        &result,
        "conf/callgate.toml",
        &[
            ("policy/shop.toml", 4, "fail-closed"),
            (
                "labels/shop.toml",
                1,
                "`[label_kinds]` has no effect on decisions",
            ),
            (
                "labels/shop.toml",
                4,
                "`[[label]]` has no effect on decisions",
            ),
        ],
    );
}

#[test]
fn dx_001_check_include_empty_list_is_valid() {
    assert_valid(
        &check_tree(&[("callgate.toml", &main_with_include("[]"))]),
        "callgate.toml",
    );
}

#[test]
fn dx_001_check_include_must_be_a_list_of_strings() {
    for include in [r#""labels/shop.toml""#, "[1]", "true"] {
        let result = check_tree(&[("callgate.toml", &main_with_include(include))]);

        assert_invalid(&result, "callgate.toml", Some(2));
        assert_mentions(&result.stderr, &["include"]);
    }
}

#[test]
fn dx_001_check_include_missing_file_is_error() {
    let result = check_tree(&[(
        "callgate.toml",
        &main_with_include(r#"["labels/missing.toml"]"#),
    )]);

    // Reported at the include entry, naming the missing file.
    assert_invalid(&result, "callgate.toml", Some(2));
    assert!(
        result.stderr.contains("labels/missing.toml"),
        "{}",
        result.stderr
    );
}

#[test]
fn dx_001_check_include_same_file_twice_is_error() {
    for include in [
        r#"["labels/shop.toml", "labels/shop.toml"]"#,
        r#"["labels/shop.toml", "./labels/shop.toml"]"#,
    ] {
        let result = check_tree(&[
            ("callgate.toml", &main_with_include(include)),
            ("labels/shop.toml", LABELS),
        ]);

        assert_invalid(&result, "callgate.toml", Some(2));
        assert!(
            result.stderr.contains("shop.toml"),
            "{include}: {}",
            result.stderr
        );
    }
}

#[test]
fn dx_001_check_include_error_inside_an_included_file_reports_its_position() {
    let policy =
        "[[rule]]\nid      = \"shop-reads\"\ntools   = [\"shop.*\"]\nverdict = \"maybe\"\n";
    let result = check_tree(&[
        (
            "callgate.toml",
            &main_with_include(r#"["policy/shop.toml"]"#),
        ),
        ("policy/shop.toml", policy),
    ]);

    assert_invalid(&result, "policy/shop.toml", Some(4));
    assert_mentions(&result.stderr, &["maybe"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_include_only_labels_and_rules_in_included_files() {
    for (contents, key) in [
        ("version = 1\n", "version"),
        ("include = [\"other.toml\"]\n", "include"),
        ("[server.other]\ncommand = \"x\"\n", "server"),
        ("[expose]\nmode = \"code\"\n", "expose"),
        ("[taint]\nconversation_ttl = \"24h\"\n", "taint"),
        ("[policy]\npresets = [\"strict\"]\n", "policy"),
    ] {
        let result = check_tree(&[
            (
                "callgate.toml",
                &main_with_include(r#"["labels/extra.toml"]"#),
            ),
            ("labels/extra.toml", contents),
            ("labels/other.toml", LABELS),
        ]);

        assert_invalid(&result, "labels/extra.toml", Some(1));
        assert_mentions(&result.stderr, &[key]);
    }
}

#[test]
fn dx_001_check_include_duplicate_rule_id_across_files_is_error() {
    let main = format!(
        "{}\n[[rule]]\nid      = \"shop-reads\"\ntools   = [\"shop.x\"]\nverdict = \"deny\"\n",
        main_with_include(r#"["policy/shop.toml"]"#)
    );
    let result = check_tree(&[("callgate.toml", &main), ("policy/shop.toml", POLICY)]);

    // The second occurrence, in the included file, is the error.
    assert_invalid_on_one_of(&result, "policy/shop.toml", &[1, 2]);
    assert_mentions(&result.stderr, &["shop-reads"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_include_label_kind_declared_twice_across_files_is_error() {
    let main = format!(
        "{}\n[label_kinds]\nsources = [\"customer_message\"]\n",
        main_with_include(r#"["labels/shop.toml"]"#)
    );
    let result = check_tree(&[("callgate.toml", &main), ("labels/shop.toml", LABELS)]);

    assert_invalid_on_one_of(&result, "labels/shop.toml", &[1, 2]);
    assert_mentions(&result.stderr, &["customer_message"]);
}

#[test]
fn dx_001_check_include_two_unconditional_label_sets_for_one_pattern_is_error() {
    let main = format!(
        "{}\n[[label]]\ntools = [\"shop.orders_list\"]\nadd   = []\n",
        main_with_include(r#"["labels/shop.toml"]"#)
    );
    let result = check_tree(&[("callgate.toml", &main), ("labels/shop.toml", LABELS)]);

    // labels/shop.toml gives shop.orders_list its labels at lines 8-10.
    assert_invalid_on_one_of(&result, "labels/shop.toml", &[8, 9]);
    assert_mentions(&result.stderr, &["shop.orders_list"]);
}

#[test]
fn dx_001_check_include_two_unconditional_label_sets_in_one_file_is_error() {
    // The rule is about the merged config, so it holds inside one file too.
    let result = check_text(&config_with(
        "[[label]]\ntools = [\"github.x\"]\nadd   = [\"untrusted\"]\n\n[[label]]\ntools = [\"github.x\"]\nadd   = []\n",
    ));

    assert_invalid_on_one_of(&result, "callgate.toml", &[10, 11]);
    assert_mentions(&result.stderr, &["github.x"]);
}

#[test]
fn dx_001_check_include_conditional_labels_may_repeat_a_pattern() {
    let result = check_text(&config_with(
        "[[label]]\ntools = [\"github.x\"]\nadd   = [\"untrusted\"]\n\n[[label]]\ntools = [\"github.x\"]\nwhen  = 'args.private'\nadd   = [\"private\"]\n",
    ));

    assert_valid_with_label_warnings(&result, "callgate.toml");
}

#[test]
fn dx_001_check_include_at_most_32_files() {
    let files = |count: usize| -> Vec<(String, String)> {
        let names: Vec<String> = (0..count).map(|i| format!("rules/r{i}.toml")).collect();
        let list = names
            .iter()
            .map(|n| format!("{n:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut files = vec![(
            "callgate.toml".to_owned(),
            main_with_include(&format!("[{list}]")),
        )];
        for (i, name) in names.into_iter().enumerate() {
            files.push((
                name,
                format!("[[rule]]\nid = \"r{i}\"\ntools = [\"shop.x\"]\nverdict = \"deny\"\n"),
            ));
        }
        files
    };
    let run = |count: usize| {
        let owned = files(count);
        let borrowed: Vec<(&str, &str)> = owned
            .iter()
            .map(|(p, c)| (p.as_str(), c.as_str()))
            .collect();
        check_tree(&borrowed)
    };

    assert_valid(&run(32), "callgate.toml");
    let too_many = run(33);
    assert_invalid(&too_many, "callgate.toml", Some(2));
    assert!(too_many.stderr.contains("32"), "{}", too_many.stderr);
}

#[test]
fn dx_001_check_include_file_over_1_mib_is_error() {
    let big = format!("{LABELS}#{}\n", "x".repeat(MIB));
    let result = check_tree(&[
        (
            "callgate.toml",
            &main_with_include(r#"["labels/shop.toml"]"#),
        ),
        ("labels/shop.toml", &big),
    ]);

    assert_invalid(&result, "labels/shop.toml", None);
    assert!(
        result.stderr.contains("1 MiB") || result.stderr.contains("1048576"),
        "{}",
        result.stderr
    );
}

#[test]
fn dx_001_check_include_non_utf8_file_is_error() {
    let dir = write_tree(&[(
        "callgate.toml",
        &main_with_include(r#"["labels/shop.toml"]"#),
    )]);
    std::fs::create_dir_all(dir.path().join("labels")).expect("create directory");
    std::fs::write(dir.path().join("labels/shop.toml"), b"# caf\xff\n").expect("write");

    let result = callgate(dir.path(), &["check", "callgate.toml"]);

    assert_invalid(&result, "labels/shop.toml", Some(1));
    let lower = result.stderr.to_lowercase();
    assert!(
        lower.contains("utf-8") || lower.contains("utf8"),
        "{}",
        result.stderr
    );
}

// --- [limits]: denial limits from 1 to 1000 (#10 fifth addendum) ----------------

/// `[limits]` with `key = value`; the value is on line 7.
fn config_with_limit(key: &str, value: &str) -> String {
    config_with(&format!("[limits]\n{key} = {value}\n"))
}

#[test]
fn dx_001_check_limits_denials_per_conversation_accepts_1_to_1000() {
    for value in ["1", "5", "1000"] {
        let result = check_text(&config_with_limit("denials_per_conversation", value));
        // Valid, with the warning that it has no effect yet (the ruling on #177).
        assert_valid_with_warnings_saying(
            &result,
            "callgate.toml",
            &[("callgate.toml", 7, "has no effect until APP-008")],
        );
    }
}

#[test]
fn dx_001_check_limits_denials_per_conversation_rejects_other_values() {
    let mut wrong = Vec::new();
    for value in ["0", "-1", "1001", "1.5", "\"5\"", "true"] {
        let result = check_text(&config_with_limit("denials_per_conversation", value));
        let reported = result.code == Some(1)
            && crate::support::names_position(&result.stderr, "callgate.toml", 7)
            && crate::support::mentions(&result.stderr, "denials_per_conversation");
        if !reported {
            wrong.push(format!(
                "{value}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "not reported at line 7:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn dx_001_check_limits_denials_per_conversation_zero_is_error() {
    let result = check_text(&config_with_limit("denials_per_conversation", "0"));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert!(
        result.stderr.contains("1000"),
        "states the range:\n{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_limits_denials_per_run_is_1_to_1000_too() {
    for value in ["1", "3", "1000"] {
        let result = check_text(&config_with_limit("denials_per_run", value));
        // Valid, with the warning that it has no effect yet (the ruling on #177).
        assert_valid_with_warnings_saying(
            &result,
            "callgate.toml",
            &[("callgate.toml", 7, "has no effect until APP-008")],
        );
    }
    for value in ["0", "-3", "1001"] {
        let result = check_text(&config_with_limit("denials_per_run", value));
        assert_invalid(&result, "callgate.toml", Some(7));
        assert_mentions(&result.stderr, &["denials_per_run"]);
    }
}

// --- [journal]: queue capacity and write timeout (#60) --------------------------------

/// `[journal]` with `key = value`; the value is on line 7.
fn config_with_journal(key: &str, value: &str) -> String {
    config_with(&format!("[journal]\n{key} = {value}\n"))
}

/// Each of `values` is an error at line 7 that names `key`; returns a report of
/// the ones that are not.
fn not_reported(key: &str, values: &[&str]) -> Vec<String> {
    let mut wrong = Vec::new();
    for value in values {
        let result = check_text(&config_with_journal(key, value));
        let reported = result.code == Some(1)
            && crate::support::names_position(&result.stderr, "callgate.toml", 7)
            && crate::support::mentions(&result.stderr, key);
        if !reported {
            wrong.push(format!(
                "{value}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    wrong
}

#[test]
fn dx_001_check_journal_queue_capacity_accepts_100_to_1000000() {
    for value in ["100", "10000", "1000000", "1_000_000"] {
        let result = check_text(&config_with_journal("queue_capacity", value));
        assert_valid(&result, "callgate.toml");
    }
}

#[test]
fn dx_001_check_journal_queue_capacity_rejects_other_values() {
    let wrong = not_reported(
        "queue_capacity",
        &["99", "0", "-1", "1000001", "\"10000\"", "10000.0", "true"],
    );
    assert!(
        wrong.is_empty(),
        "not reported at line 7:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn dx_001_check_journal_queue_capacity_below_100_is_error() {
    let result = check_text(&config_with_journal("queue_capacity", "99"));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert!(
        result.stderr.contains("100")
            && (result.stderr.contains("1000000") || result.stderr.contains("1,000,000")),
        "states the range:\n{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_journal_write_timeout_accepts_1s_to_10m() {
    let mut wrong = Vec::new();
    for value in ["1s", "30s", "1000ms", "1500ms", "90s", "600s", "10m"] {
        let result = check_text(&config_with_journal("write_timeout", &format!("{value:?}")));
        if result.code != Some(0) {
            wrong.push(format!(
                "{value:?}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "valid timeouts rejected:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn dx_001_check_journal_write_timeout_rejects_other_values() {
    let wrong = not_reported(
        "write_timeout",
        &[
            "\"999ms\"",
            "\"0s\"",
            "\"601s\"",
            "\"11m\"",
            "\"1h\"",
            "\"1d\"",
            "\"30\"",
            "\"\"",
            "\"-1s\"",
            "\"1.5s\"",
            "\"30S\"",
            "\"1w\"",
            "30",
        ],
    );
    assert!(
        wrong.is_empty(),
        "not reported at line 7:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn dx_001_check_journal_write_timeout_over_10m_is_error() {
    let result = check_text(&config_with_journal("write_timeout", "\"11m\""));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert_mentions(&result.stderr, &["write_timeout", "11m", "10m"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_journal_write_timeout_must_be_a_string() {
    let result = check_text(&config_with_journal("write_timeout", "30"));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert_mentions(&result.stderr, &["write_timeout", "string"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_journal_unknown_key_names_the_known_ones() {
    let result = check_text(&config_with_journal("queue_capacty", "10000"));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert_mentions(&result.stderr, &["queue_capacty", "queue_capacity"]);
}

#[test]
fn dx_001_check_execute_limits_calls_is_error() {
    // The per-run call limit has one home, [limits] calls_per_run (#57); a
    // second setting under [execute] limits would invite conflicts.
    let result = check_text(&config_with(
        "[execute]\nlimits = { wall_ms = 30000, calls = 100 }\n",
    ));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert_mentions(&result.stderr, &["calls", "calls_per_run"]);
    assert!(
        result.stderr.contains("[limits]"),
        "the hint names the right table:\n{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_execute_limits_without_calls_are_valid() {
    let result = check_text(&config_with(
        "[execute]\nlimits = { wall_ms = 30000, memory_mb = 256, output_kb = 64 }\n\n[limits]\ncalls_per_run = 100\n",
    ));

    assert_valid(&result, "callgate.toml");
}

#[test]
fn exe_003_check_refuses_out_of_range_limits() {
    // Zero, negative and non-integer values, and values over the hard
    // maxima (wall and CPU 600,000 ms, memory 4,096 MiB, output 1,024 KB,
    // recursion 10,000), each reported on its own line (#28).
    let low = check_text(&config_with(
        "[execute.limits]\nwall_ms = 0\ncpu_ms = -1\nmemory_mb = 1.5\noutput_kb = \"64\"\nrecursion = 0\n",
    ));
    let high = check_text(&config_with(
        "[execute.limits]\nwall_ms = 600001\ncpu_ms = 600001\nmemory_mb = 4097\noutput_kb = 1025\nrecursion = 10001\n",
    ));

    for result in [&low, &high] {
        assert_invalid(result, "callgate.toml", None);
        for (line, key) in [
            (7, "wall_ms"),
            (8, "cpu_ms"),
            (9, "memory_mb"),
            (10, "output_kb"),
            (11, "recursion"),
        ] {
            assert!(
                names_position(&result.stderr, "callgate.toml", line),
                "{key} on line {line} is not reported:\n{}",
                result.stderr
            );
            assert_mentions(&result.stderr, &[key]);
        }
    }
    insta::assert_snapshot!("exe_003_check_refuses_out_of_range_limits_low", low.stderr);
    insta::assert_snapshot!(
        "exe_003_check_refuses_out_of_range_limits_high",
        high.stderr
    );
}

#[test]
fn exe_003_check_accepts_limits_from_1_to_the_hard_maxima() {
    for body in [
        "[execute.limits]\nwall_ms = 600000\ncpu_ms = 600000\nmemory_mb = 4096\noutput_kb = 1024\nrecursion = 10000\n",
        "[execute.limits]\nwall_ms = 1\ncpu_ms = 1\nmemory_mb = 1\noutput_kb = 1\nrecursion = 1\n",
    ] {
        assert_valid(&check_text(&config_with(body)), "callgate.toml");
    }
}

#[test]
fn dx_001_check_server_with_command_and_url_is_error() {
    let result = check_fixture("invalid", "server-with-command-and-url.toml");

    // Either the server's header or one of the two keys is a fair position.
    assert_invalid(&result, "server-with-command-and-url.toml", None);
    assert!(
        [4, 5, 6].iter().any(|line| names_position(
            &result.stderr,
            "server-with-command-and-url.toml",
            *line
        )),
        "no position on lines 4-6:\n{}",
        result.stderr
    );
    assert_mentions(&result.stderr, &["github", "command", "url"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_missing_version_is_error() {
    let result = check_fixture("invalid", "missing-version.toml");

    assert_invalid(&result, "missing-version.toml", None);
    assert_mentions(&result.stderr, &["version"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_unsupported_version_is_error() {
    let result = check_fixture("invalid", "unsupported-version.toml");

    assert_invalid(&result, "unsupported-version.toml", Some(2));
    assert_mentions(&result.stderr, &["version"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_section_version_is_error() {
    // The file has one top-level version; `[policy] version` is an unknown key.
    let result = check_fixture("invalid", "policy-version.toml");

    assert_invalid(&result, "policy-version.toml", Some(8));
    assert_mentions(&result.stderr, &["version", "policy"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_enum_field_must_be_a_string() {
    let result = check_fixture("invalid", "enum-not-a-string.toml");

    assert_invalid(&result, "enum-not-a-string.toml", Some(8));
    assert_mentions(&result.stderr, &["tier", "string"]);
    insta::assert_snapshot!(result.stderr);
}

/// A config whose only rule uses `pattern`; the pattern is on line 9.
fn config_with_rule_pattern(pattern: &str) -> String {
    format!(
        "version = 1\n\n[server.github]\ncommand = \"g\"\n\n[[rule]]\nid      = \"r\"\nverdict = \"allow\"\ntools   = [{pattern:?}]\n"
    )
}

#[test]
fn dx_001_check_accepts_valid_tool_patterns() {
    let mut wrong = Vec::new();
    for pattern in [
        "*",
        "github.*",
        "*.delete_*",
        "github.issues.list",
        "git-hub_2.get_issue",
        "*.*",
        "github.get_*",
    ] {
        let dir = tempfile::tempdir().expect("temporary directory");
        write(
            dir.path(),
            "callgate.toml",
            config_with_rule_pattern(pattern),
        );
        let result = callgate(dir.path(), &["check", "callgate.toml"]);
        if result.code != Some(0) {
            wrong.push(format!(
                "{pattern:?}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "valid patterns rejected:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn dx_001_check_rejects_invalid_tool_patterns() {
    let mut wrong = Vec::new();
    for pattern in [
        "",
        "github",
        "github.",
        ".x",
        "github.[issues",
        "git hub.x",
        "github.x?",
        "github/x",
        "github.é",
    ] {
        let dir = tempfile::tempdir().expect("temporary directory");
        write(
            dir.path(),
            "callgate.toml",
            config_with_rule_pattern(pattern),
        );
        let result = callgate(dir.path(), &["check", "callgate.toml"]);
        let positioned = crate::support::names_position(&result.stderr, "callgate.toml", 9);
        if result.code != Some(1)
            || !positioned
            || !crate::support::mentions(&result.stderr, "tools")
        {
            wrong.push(format!(
                "{pattern:?}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "invalid patterns not reported at line 9:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn dx_001_check_label_tool_patterns_are_checked() {
    let dir = tempfile::tempdir().expect("temporary directory");
    write(
        dir.path(),
        "callgate.toml",
        "version = 1\n\n[server.github]\ncommand = \"g\"\n\n[[label]]\ntools = [\"github.\"]\nadd   = [\"untrusted\"]\n",
    );

    let result = callgate(dir.path(), &["check", "callgate.toml"]);

    assert_invalid(&result, "callgate.toml", Some(7));
    assert_mentions(&result.stderr, &["tools"]);
}

#[test]
fn dx_001_check_without_a_file_and_no_callgate_toml_is_error() {
    let dir = tempfile::tempdir().expect("temporary directory");

    let result = callgate(dir.path(), &["check"]);

    // Says which file it looked for and how to pass a path instead.
    assert_invalid(&result, "callgate.toml", None);
    assert!(
        result.stderr.contains("callgate check"),
        "{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_file_over_1_mib_is_error() {
    let dir = tempfile::tempdir().expect("temporary directory");
    write(dir.path(), "too-big.toml", config_of_size(MIB + 1));

    let result = callgate(dir.path(), &["check", "too-big.toml"]);

    assert_invalid(&result, "too-big.toml", None);
    assert!(
        result.stderr.contains("1 MiB") || result.stderr.contains("1048576"),
        "the message states the limit:\n{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

// `ulimit -v` is not available on macOS.
#[cfg(target_os = "linux")]
#[test]
fn dx_001_check_reads_at_most_the_size_limit() {
    // /dev/zero never ends. A bounded reader stops after 1 MiB + 1 byte (or
    // refuses a file that is not a regular file); an unbounded one runs out of
    // memory. The address-space limit keeps a failing implementation from
    // eating the machine's memory before the timeout kills it.
    let dir = tempfile::tempdir().expect("temporary directory");
    let mut command = assert_cmd::Command::new("/bin/sh");
    command.args([
        "-c",
        r#"ulimit -v 4194304 && exec "$0" check /dev/zero"#,
        env!("CARGO_BIN_EXE_callgate"),
    ]);

    let result = crate::support::run(&mut command, dir.path());

    assert_invalid(&result, "/dev/zero", None);
}

/// A named pipe nobody writes to: opening it for reading would block forever.
#[cfg(unix)]
fn mkfifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");
}

#[cfg(unix)]
#[test]
fn dx_001_check_fifo_without_a_writer_is_an_error_not_a_hang() {
    // The main file and an included file: `check` must finish (exit 1), not wait.
    let dir = tempfile::tempdir().expect("temporary directory");
    mkfifo(&dir.path().join("pipe.toml"));
    std::fs::create_dir(dir.path().join("labels")).expect("create directory");
    mkfifo(&dir.path().join("labels/pipe.toml"));
    write(
        dir.path(),
        "callgate.toml",
        "version = 1\ninclude = [\"labels/pipe.toml\"]\n\n[server.s]\ncommand = \"s\"\n",
    );

    let limit = std::time::Duration::from_secs(10);
    let main = crate::support::callgate_within(dir.path(), &["check", "pipe.toml"], limit);
    let included = crate::support::callgate_within(dir.path(), &["check", "callgate.toml"], limit);

    assert_invalid(&main, "pipe.toml", None);
    assert_invalid(&included, "labels/pipe.toml", None);
}

#[test]
fn dx_001_check_invalid_utf8_is_error() {
    let dir = tempfile::tempdir().expect("temporary directory");
    // The byte 0xFF is never valid UTF-8; it is at line 2, column 6.
    write(dir.path(), "invalid-utf8.toml", b"version = 1\n# caf\xff\n");

    let result = callgate(dir.path(), &["check", "invalid-utf8.toml"]);

    assert_invalid(&result, "invalid-utf8.toml", Some(2));
    let lower = result.stderr.to_lowercase();
    assert!(
        lower.contains("utf-8") || lower.contains("utf8"),
        "{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_empty_file_is_error() {
    let dir = tempfile::tempdir().expect("temporary directory");
    write(dir.path(), "empty.toml", "");

    let result = callgate(dir.path(), &["check", "empty.toml"]);

    assert_invalid(&result, "empty.toml", None);
    assert!(
        result.stderr.to_lowercase().contains("empty"),
        "{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn dx_001_check_missing_file_is_error() {
    let dir = tempfile::tempdir().expect("temporary directory");

    let result = callgate(dir.path(), &["check", "missing.toml"]);

    // No snapshot: the operating system's error text differs by platform.
    assert_invalid(&result, "missing.toml", None);
}

#[test]
fn dx_001_check_never_repeats_credentials() {
    // A credential pasted into the wrong place must not end up in terminal or CI logs.
    let dir = tempfile::tempdir().expect("temporary directory");
    write(
        dir.path(),
        "callgate.toml",
        r#"version = 1

[server.a]
url = "https://alice:CANARY-url-password@mcp.example/mcp"

[server.b]
url  = "https://mcp.example/mcp"
auth = "ghp_CANARYpastedtoken0123456789"
"#,
    );

    let result = callgate(dir.path(), &["check", "callgate.toml"]);

    assert_invalid(&result, "callgate.toml", Some(4));
    assert!(
        names_position(&result.stderr, "callgate.toml", 8),
        "{}",
        result.stderr
    );
    // The url error tells the operator where credentials go instead.
    assert!(result.stderr.contains("secret:"), "{}", result.stderr);
    for secret in ["CANARY", "alice"] {
        assert!(
            !result.stderr.contains(secret),
            "stderr repeats {secret:?}:\n{}",
            result.stderr
        );
    }
}

/// #181: the dispatcher refuses every `auth` that is not `secret:<name>`
/// until OAuth arrives with CRD-004, so a config with `auth = "oauth"`
/// never starts. `check` refuses it, saying when it arrives and what to use
/// meanwhile, as a config it accepts is one that loads.
#[test]
fn dx_001_check_refuses_oauth_until_crd_004() {
    let result = check_text(
        "version = 1\n\n[server.linear]\nurl  = \"https://mcp.linear.example/mcp\"\nauth = \"oauth\"\n",
    );

    assert_invalid(&result, "callgate.toml", Some(5));
    assert!(
        result.stderr.contains("CRD-004 (Phase 4)"),
        "the requirement and its phase are not named: {}",
        result.stderr
    );
    assert!(
        result.stderr.contains("secret:<name>"),
        "the message does not say what to use: {}",
        result.stderr
    );
}

/// The fresh docs walk on #177: the hint for `hybrid` reads as a sentence,
/// naming the modes there are with "or".
#[test]
fn dx_001_check_hybrid_hint_names_the_modes_there_are() {
    let result = check_text(&config_with("[expose]\nmode = \"hybrid\"\n"));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert!(
        result
            .stderr
            .contains("hint: use `code` or `passthrough` for now"),
        "{}",
        result.stderr
    );
}

/// #181 and the ruling on #177: `serve` refuses `hybrid` until EXP-004, so
/// `check` refuses it too, naming the modes there are.
#[test]
fn dx_001_check_refuses_hybrid_until_exp_004() {
    let result = check_text(&config_with("[expose]\nmode = \"hybrid\"\n"));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert_mentions(&result.stderr, &["code", "passthrough"]);
    assert!(
        result.stderr.contains("EXP-004 (Phase 2)"),
        "the requirement and its phase are not named: {}",
        result.stderr
    );
}

#[test]
fn dx_001_check_reports_every_error_in_file_order() {
    let dir = tempfile::tempdir().expect("temporary directory");
    write(
        dir.path(),
        "callgate.toml",
        "version = 1\nbogus = 1\n\n[server.a]\ncommand = \"a\"\nfoo = 1\n\n[[rule]]\nid = \"r\"\nverdict = \"nope\"\n",
    );

    let result = callgate(dir.path(), &["check", "callgate.toml"]);

    assert_invalid(&result, "callgate.toml", Some(2));
    let lines: Vec<u32> = [2, 6, 10]
        .into_iter()
        .filter(|line| names_position(&result.stderr, "callgate.toml", *line))
        .collect();
    assert_eq!(
        lines,
        [2, 6, 10],
        "every error is reported:\n{}",
        result.stderr
    );
    let at = |line: u32| {
        result
            .stderr
            .find(&format!("callgate.toml:{line}:"))
            .expect("position")
    };
    assert!(
        at(2) < at(6) && at(6) < at(10),
        "in file order:\n{}",
        result.stderr
    );
}

#[test]
fn dx_001_check_positions_are_right_with_crlf_line_endings() {
    let dir = tempfile::tempdir().expect("temporary directory");
    write(
        dir.path(),
        "callgate.toml",
        "version = 1\r\n\r\n[server.github]\r\ncommand = \"x\"\r\narg = []\r\n",
    );

    let result = callgate(dir.path(), &["check", "callgate.toml"]);

    assert_invalid(&result, "callgate.toml", Some(5));
    assert!(
        result.stderr.contains("callgate.toml:5:1:"),
        "{}",
        result.stderr
    );
}

#[test]
fn dx_001_check_deep_nesting_is_an_error_not_a_crash() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let depth = 200_000; // 400 kB: under the size limit
    write(
        dir.path(),
        "callgate.toml",
        format!(
            "version = 1\nx = {}{}\n",
            "[".repeat(depth),
            "]".repeat(depth)
        ),
    );

    let result = callgate(dir.path(), &["check", "callgate.toml"]);

    assert_invalid(&result, "callgate.toml", Some(2));
}

#[test]
fn dx_001_check_directory_is_error() {
    let dir = tempfile::tempdir().expect("temporary directory");
    std::fs::create_dir(dir.path().join("callgate.toml")).expect("create a directory");

    let result = callgate(dir.path(), &["check", "callgate.toml"]);

    assert_invalid(&result, "callgate.toml", None);
}

// --- usage and help ---------------------------------------------------------------------

#[test]
fn dx_001_check_unknown_flag_is_usage_error() {
    let result = callgate(
        &fixture_dir("valid"),
        &["check", "--no-such-flag", "minimal.toml"],
    );

    assert_eq!(result.code, Some(2), "stderr:\n{}", result.stderr);
    assert_mentions(&result.stderr, &["--no-such-flag"]);
}

#[test]
fn dx_001_check_help_documents_exit_codes() {
    let dir = tempfile::tempdir().expect("temporary directory");

    let result = callgate(dir.path(), &["check", "--help"]);

    assert_eq!(result.code, Some(0), "stderr:\n{}", result.stderr);
    let help = result.stdout.to_lowercase();
    assert!(
        help.contains("exit status") || help.contains("exit code"),
        "`callgate check --help` documents its exit codes:\n{}",
        result.stdout
    );
    insta::assert_snapshot!(result.stdout);
}

// --- fixtures stay in step with the docs --------------------------------------------------

/// The first ```toml block after `heading` in a file under docs/.
fn doc_example(doc: &str, heading: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs")
        .join(doc);
    let text = std::fs::read_to_string(&path).expect("read the doc");
    let section = &text[text.find(heading).expect("heading in the doc")..];
    let start = section.find("```toml\n").expect("a toml block") + "```toml\n".len();
    let end = section[start..].find("```").expect("end of the toml block");
    section[start..start + end].to_string()
}

/// Passes by design: it fails when the docs change and the fixtures do not.
#[test]
fn dx_001_check_fixtures_match_the_docs() {
    let read = |file: &str| {
        std::fs::read_to_string(fixture_dir("valid").join(file)).expect("read fixture")
    };
    assert_eq!(
        read("full.toml"),
        doc_example(
            "architecture/interface.md",
            "## Configuration: `callgate.toml`"
        ),
        "valid/full.toml must equal the example in docs/architecture/interface.md"
    );
    assert!(
        read("policy.toml").contains(&doc_example("architecture/gate.md", "## Policy file")),
        "valid/policy.toml must contain the example in docs/architecture/gate.md"
    );
}

// --- [server.<name>] timeout and concurrency (CON-003, #18) -------------------------------

/// A stdio server with `key = value`; the value is on line 5.
fn config_with_server_key(key: &str, value: &str) -> String {
    format!("version = 1\n\n[server.github]\ncommand = \"g\"\n{key} = {value}\n")
}

/// Each of `values` for `key` is an error at line 5 naming the key; returns
/// the ones that are not.
fn server_key_not_reported(key: &str, values: &[&str]) -> Vec<String> {
    let mut wrong = Vec::new();
    for value in values {
        let result = check_text(&config_with_server_key(key, value));
        let reported = result.code == Some(1)
            && names_position(&result.stderr, "callgate.toml", 5)
            && result.stderr.contains(key);
        if !reported {
            wrong.push(format!(
                "{value}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    wrong
}

#[test]
fn con_003_check_server_timeout_accepts_1s_to_30m() {
    for value in [
        "\"1s\"",
        "\"60s\"",
        "\"1000ms\"",
        "\"90s\"",
        "\"30m\"",
        "\"1800s\"",
    ] {
        assert_valid(
            &check_text(&config_with_server_key("timeout", value)),
            "callgate.toml",
        );
    }
}

#[test]
fn con_003_check_server_timeout_rejects_other_values() {
    let wrong = server_key_not_reported(
        "timeout",
        &[
            "\"999ms\"",
            "\"0s\"",
            "\"31m\"",
            "\"1801s\"",
            "\"1h\"",
            "\"30\"",
            "\"\"",
            "\"-1s\"",
            "30",
        ],
    );
    assert!(
        wrong.is_empty(),
        "not reported at line 5:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn con_003_check_server_timeout_over_30m_is_error() {
    let result = check_text(&config_with_server_key("timeout", "\"31m\""));

    assert_invalid(&result, "callgate.toml", Some(5));
    assert_mentions(&result.stderr, &["timeout", "31m", "30m"]);
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn con_003_check_server_concurrency_accepts_1_to_256() {
    for value in ["1", "8", "256"] {
        assert_valid(
            &check_text(&config_with_server_key("concurrency", value)),
            "callgate.toml",
        );
    }
}

#[test]
fn con_003_check_server_concurrency_rejects_other_values() {
    let wrong = server_key_not_reported("concurrency", &["0", "257", "-1", "\"8\"", "8.5", "true"]);
    assert!(
        wrong.is_empty(),
        "not reported at line 5:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn con_003_check_server_concurrency_zero_is_error() {
    let result = check_text(&config_with_server_key("concurrency", "0"));

    assert_invalid(&result, "callgate.toml", Some(5));
    assert!(
        result.stderr.contains("256"),
        "states the range:\n{}",
        result.stderr
    );
    insta::assert_snapshot!(result.stderr);
}

#[test]
fn con_003_check_server_timeout_and_concurrency_apply_to_http_servers_too() {
    let result = check_text(
        "version = 1\n\n[server.linear]\nurl = \"https://mcp.linear.app/mcp\"\ntimeout = \"2m\"\nconcurrency = 4\n",
    );

    assert_valid(&result, "callgate.toml");
}

// --- secret names (CRD-001, #32) ----------------------------------------------------

/// A server whose `env` references `secret:<name>`; the reference is on line 5.
fn config_with_secret(name: &str) -> String {
    format!(
        "version = 1\n\n[server.github]\ncommand = \"g\"\nenv = {{ TOKEN = \"secret:{name}\" }}\n"
    )
}

#[test]
fn crd_001_check_accepts_secret_names_that_follow_the_rule() {
    let longest = "a".repeat(64);
    for name in [
        "github-readonly",
        "callgate.journal-mac",
        "bikroy_buddy",
        "2fa",
        longest.as_str(),
    ] {
        let result = check_text(&config_with_secret(name));
        assert_valid(&result, "callgate.toml");
    }
}

#[test]
fn crd_001_check_rejects_secret_names_outside_the_rule() {
    // `^[a-z0-9][a-z0-9_.-]{0,63}$`
    let too_long = "a".repeat(65);
    let mut wrong = Vec::new();
    for name in [
        "GitHub",
        "-github",
        ".github",
        "_github",
        "git hub",
        too_long.as_str(),
    ] {
        let result = check_text(&config_with_secret(name));
        let reported = result.code == Some(1)
            && names_position(&result.stderr, "callgate.toml", 5)
            && result.stderr.contains("a-z0-9");
        if !reported {
            wrong.push(format!(
                "{name:?}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "invalid secret names not reported at line 5 with the rule:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn crd_001_check_rejects_an_invalid_secret_name_in_auth() {
    let result = check_text(
        "version = 1\n\n[server.shop]\nurl  = \"https://bikroybuddy.example/mcp\"\nauth = \"secret:BikroyBuddy\"\n",
    );

    assert_invalid(&result, "callgate.toml", Some(5));
    assert_mentions(&result.stderr, &["BikroyBuddy"]);
}

#[test]
fn crd_001_secrets_set_never_takes_a_value_from_the_command_line() {
    let dir = tempfile::tempdir().expect("temporary directory");

    let result = callgate(
        dir.path(),
        &["secrets", "set", "github-readonly", "ghp-CANARY-argv"],
    );

    assert_eq!(
        result.code,
        Some(2),
        "a value in argv is a usage error:\n{}",
        result.stderr
    );
    assert!(
        result.stderr.contains("stdin"),
        "says where the value comes from:\n{}",
        result.stderr
    );
    assert!(!result.stdout.contains("CANARY"), "{}", result.stdout);
    assert!(!result.stderr.contains("CANARY"), "{}", result.stderr);
}

// --- [secrets] (CRD-001, #32) ----------------------------------------------------------

/// `[secrets]` with `body`; its first key is on line 7.
fn config_with_secrets(body: &str) -> String {
    config_with(&format!("[secrets]\n{body}"))
}

#[test]
fn crd_001_check_accepts_each_secret_backend() {
    for body in [
        "backend = \"keychain\"\n",
        "backend = \"env\"\n",
        "backend = \"file\"\n",
        "backend = \"file\"\nfile = \"~/.config/callgate/secrets.toml\"\n",
        "",
    ] {
        let result = check_text(&config_with_secrets(body));
        assert_valid(&result, "callgate.toml");
    }
}

#[test]
fn crd_001_check_rejects_a_bad_secrets_section() {
    let mut wrong = Vec::new();
    for (body, needle) in [
        ("backend = \"vault\"\n", "vault"),
        ("backend = 1\n", "backend"),
        ("file = 7\n", "file"),
        ("backend = \"file\"\npath = \"x\"\n", "path"),
    ] {
        let result = check_text(&config_with_secrets(body));
        let reported = result.code == Some(1)
            && (names_position(&result.stderr, "callgate.toml", 7)
                || names_position(&result.stderr, "callgate.toml", 8))
            && result.stderr.contains(needle);
        if !reported {
            wrong.push(format!(
                "{body:?}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    assert!(wrong.is_empty(), "not reported:\n{}", wrong.join("\n"));
    let vault = check_text(&config_with_secrets("backend = \"vault\"\n"));
    for backend in ["keychain", "env", "file"] {
        assert!(
            vault.stderr.contains(backend),
            "the error lists {backend}:\n{}",
            vault.stderr
        );
    }
}

#[test]
fn crd_001_secrets_list_on_env_shows_variable_names_and_no_values() {
    let dir = tempfile::tempdir().expect("dir");
    let home = tempfile::tempdir().expect("home");
    write(
        dir.path(),
        "callgate.toml",
        config_with_secrets("backend = \"env\"\n"),
    );
    let env = [
        ("CALLGATE_SECRET_GITHUB_READONLY", "ghp-CANARY-list-1"),
        ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", "bWFj-CANARY-list-2"),
        ("GITHUB_TOKEN", "not-a-callgate-secret"),
    ];

    for args in [&["secrets", "list"][..], &["secrets", "list", "--json"]] {
        let result = crate::support::callgate_with_env(dir.path(), home.path(), &env, args);
        assert_eq!(result.code, Some(0), "{}", result.stderr);
        for name in [
            "CALLGATE_SECRET_GITHUB_READONLY",
            "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
            "env",
        ] {
            assert!(
                result.stdout.contains(name),
                "{args:?} does not list {name}:\n{}",
                result.stdout
            );
        }
        assert!(
            !result.stdout.contains("GITHUB_TOKEN\""),
            "{}",
            result.stdout
        );
        for leaked in ["CANARY", "not-a-callgate-secret"] {
            assert!(
                !result.stdout.contains(leaked),
                "{args:?} printed a value:\n{}",
                result.stdout
            );
            assert!(
                !result.stderr.contains(leaked),
                "{args:?} printed a value:\n{}",
                result.stderr
            );
        }
    }
}

#[test]
fn exp_002_check_refuses_servers_whose_script_names_collide() {
    // Scripts call `<server>.<tool>` with the server's Python identifier
    // (`callgate_proto::python::identifier`: `-` becomes `_`, a leading digit
    // gets `_`, a keyword gets a trailing `_`, at most 64 characters). Two
    // servers with one identifier would leave one of them out of scripts, so
    // `check` refuses the config, in every mode, as it refuses `__` (decision
    // on #102).
    let long = "s".repeat(64);
    let pairs = [
        ("a-b".to_owned(), "a_b".to_owned()),
        ("from".to_owned(), "from_".to_owned()),
        ("1x".to_owned(), "_1x".to_owned()),
        (format!("{long}x"), format!("{long}y")),
    ];
    let mut wrong = Vec::new();
    for (first, second) in &pairs {
        for mode in [
            "",
            "[expose]\nmode = \"passthrough\"\n\n",
            "[expose]\nmode = \"code\"\n\n",
        ] {
            let text = format!(
                "version = 1\n\n{mode}[server.{first}]\ncommand = \"x\"\n\n[server.{second}]\ncommand = \"x\"\n"
            );
            let line_of = |name: &str| {
                let header = format!("[server.{name}]");
                u32::try_from(text.lines().position(|l| l == header).expect("header") + 1)
                    .expect("fits")
            };
            let result = check_text(&text);
            let reported = result.code == Some(1)
                && result.stdout.is_empty()
                && (names_position(&result.stderr, "callgate.toml", line_of(second))
                    || names_position(&result.stderr, "callgate.toml", line_of(first)))
                && result.stderr.contains(first.as_str())
                && result.stderr.contains(second.as_str());
            if !reported {
                wrong.push(format!(
                    "{first} and {second} with {mode:?}: exit {:?}\n{}",
                    result.code, result.stderr
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "not refused:\n{}", wrong.join("\n"));

    // Names that stay apart are fine.
    for (first, second) in [("a-b", "ab"), ("from", "frm"), ("a_b", "a_c")] {
        let text = format!(
            "version = 1\n\n[server.{first}]\ncommand = \"x\"\n\n[server.{second}]\ncommand = \"x\"\n"
        );
        let result = check_text(&text);
        assert_eq!(
            result.code,
            Some(0),
            "{first} and {second}:\n{}",
            result.stderr
        );
    }
}

#[test]
fn jrn_001_check_accepts_only_known_durability_values() {
    // `[journal] durability` is `process` or `fsync` (decision on #122);
    // anything else, of any type or case, is an error naming the key.
    for value in ["\"process\"", "\"fsync\""] {
        assert_valid(
            &check_text(&config_with_journal("durability", value)),
            "callgate.toml",
        );
    }
    let wrong = not_reported(
        "durability",
        &[
            "\"eventually\"",
            "\"FSYNC\"",
            "\"Process\"",
            "\"\"",
            "\"fsync \"",
            "\"full\"",
            "1",
            "true",
            "[\"fsync\"]",
        ],
    );
    assert!(wrong.is_empty(), "accepted:\n{}", wrong.join("\n"));
}

/// The review of #188: the hint for an unknown durability names the two
/// values with "or", as the `hybrid` hint does, not as a comma list.
#[test]
fn dx_001_check_durability_hint_names_the_values_with_or() {
    let result = check_text(&config_with_journal("durability", "\"eventually\""));

    assert_invalid(&result, "callgate.toml", Some(7));
    assert!(
        result
            .stderr
            .contains("hint: `durability` is `process` or `fsync`: "),
        "{}",
        result.stderr
    );
}

#[test]
fn exe_004_check_output_store_mb_is_1_to_4096() {
    // `[execute] output_store_mb`: the most MiB of stored outputs the
    // process keeps, across every session (decision on #109). It is an
    // integer from 1 to 4,096; anything else is an error on its line that
    // names the key.
    let config = |value: &str| config_with(&format!("[execute]\noutput_store_mb = {value}\n"));
    for value in ["1", "256", "4096"] {
        assert_valid(&check_text(&config(value)), "callgate.toml");
    }
    let mut wrong = Vec::new();
    for value in ["0", "-1", "4097", "1.5", "\"256\"", "true", "[256]"] {
        let result = check_text(&config(value));
        let reported = result.code == Some(1)
            && crate::support::names_position(&result.stderr, "callgate.toml", 7)
            && crate::support::mentions(&result.stderr, "output_store_mb");
        if !reported {
            wrong.push(format!(
                "{value}: exit {:?}\n{}",
                result.code, result.stderr
            ));
        }
    }
    assert!(wrong.is_empty(), "accepted:\n{}", wrong.join("\n"));
}

#[test]
fn crd_002_check_env_inherit_takes_variable_names_only() {
    // `env_inherit` names more of serve's variables for a stdio server to
    // get: names only, `[A-Z_][A-Z0-9_]*`, and never a `CALLGATE_*` one
    // (decision on #114).
    for value in ["[]", "[\"HTTPS_PROXY\", \"NO_PROXY\"]", "[\"_X1\"]"] {
        assert_valid(
            &check_text(&config_with_server_key("env_inherit", value)),
            "callgate.toml",
        );
    }
    let wrong = server_key_not_reported(
        "env_inherit",
        &[
            "[\"CALLGATE_SECRET_GITHUB\"]",
            "[\"CALLGATE_LOG\"]",
            "[\"https_proxy\"]",
            "[\"1ABC\"]",
            "[\"A-B\"]",
            "[\"\"]",
            "[\"HTTPS_PROXY=http://proxy\"]",
            "[\"HTTPS PROXY\"]",
            "[1]",
            "\"HTTPS_PROXY\"",
            "{ HTTPS_PROXY = \"x\" }",
        ],
    );
    assert!(wrong.is_empty(), "accepted:\n{}", wrong.join("\n"));
}

#[test]
fn exe_004_check_refuses_a_server_named_callgate() {
    // `callgate` is the module scripts use for `callgate.read_output` (#29),
    // so no server may take its name.
    let result = check_text("version = 1\n\n[server.callgate]\ncommand = \"g\"\n");

    assert_invalid(&result, "callgate.toml", Some(3));
    assert_mentions(&result.stderr, &["callgate"]);
    assert!(
        result.stderr.contains("reserved"),
        "the message says why:\n{}",
        result.stderr
    );
}

#[test]
fn dx_001_check_diagnostics_escape_untrusted_text() {
    // Design review on #133: a diagnostic quotes what the config says, and a
    // config can come with a cloned repository. A key holding an OSC title,
    // SGR, CR, a bidi override, a zero-width space, a line separator, C1's
    // CSI and DEL reaches neither the terminal nor `--json` raw.
    let hostile = "\u{1b}]0;owned\u{7}\u{1b}[31mRED\r\u{202e}FORGED\u{200b}\u{2028}\u{9b}2J\u{7f}";
    let key = toml_basic(&format!("k{hostile}"));
    let config = config_with(&format!("[server.a]\ncommand = \"a\"\n{key} = 1\n"));
    let unsafe_char = |c: char| {
        (c.is_control() && c != '\n')
            || matches!(
                u32::from(c),
                0x00AD | 0x061C | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x2064
                    | 0x2066..=0x206F | 0xFEFF
            )
    };
    let mut problems = Vec::new();
    for json in [false, true] {
        let dir = tempfile::tempdir().expect("dir");
        write(dir.path(), "callgate.toml", &config);
        let mut args = vec!["check", "callgate.toml"];
        if json {
            args.push("--json");
        }
        let result = callgate(dir.path(), &args);
        assert_eq!(result.code, Some(1), "{}", result.stderr);
        for (stream, text) in [("stdout", &result.stdout), ("stderr", &result.stderr)] {
            let raw: Vec<String> = text
                .chars()
                .filter(|c| unsafe_char(*c))
                .map(|c| format!("U+{:04X}", u32::from(c)))
                .collect();
            if !raw.is_empty() {
                problems.push(format!("{} ({stream}): raw {raw:?}", args.join(" ")));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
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

#[test]
fn dx_001_check_refuses_an_unknown_preset() {
    // #149, item 2: a preset name callgate does not know is an error at its
    // position, naming the presets there are.
    let result = check_text(&config_with(
        "[policy]\npresets = [\"read-only\", \"no-such-preset\"]\n",
    ));
    assert_invalid(&result, "callgate.toml", Some(7));
    assert!(
        result.stderr.contains("no-such-preset"),
        "the error does not name the preset:\n{}",
        result.stderr
    );
    for known in ["read-only", "ask-on-write", "no-trifecta", "strict"] {
        assert!(
            result.stderr.contains(known),
            "the error does not list the preset {known}:\n{}",
            result.stderr
        );
    }
}

#[test]
fn dx_001_check_warns_that_named_presets_have_no_effect_yet() {
    // #149, item 2: presets take effect with GAT-006 in Phase 2. A config
    // that names one is valid, and `check` says, on stderr and in `--json`,
    // that it has no effect yet, rather than only "ok, 0 rules".
    let dir = tempfile::tempdir().expect("temporary directory");
    write(
        dir.path(),
        "callgate.toml",
        config_with("[policy]\npresets = [\"read-only\"]\n"),
    );
    let text = callgate(dir.path(), &["check", "callgate.toml"]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    assert!(text.stdout.contains("callgate.toml"), "{}", text.stdout);
    let warning = text
        .stderr
        .lines()
        .find(|line| line.contains("warning") && line.contains("read-only"))
        .unwrap_or_else(|| panic!("no warning names the preset:\n{}", text.stderr));
    assert!(
        warning.contains("Phase 2") || text.stderr.contains("Phase 2"),
        "the warning does not say when presets take effect:\n{}",
        text.stderr
    );

    let json = callgate(dir.path(), &["check", "callgate.toml", "--json"]);
    assert_eq!(json.code, Some(0), "{}", json.stderr);
    let document: serde_json::Value =
        serde_json::from_str(&json.stdout).expect("one JSON document");
    assert_eq!(document["valid"], serde_json::json!(true), "{document}");
    let warnings = document["warnings"].as_array().expect("warnings");
    assert!(
        warnings.iter().any(|w| {
            let message = w["message"].as_str().unwrap_or_default();
            message.contains("read-only") && message.contains("Phase 2")
        }),
        "--json has no warning about the preset: {document}"
    );
}

#[test]
fn dx_001_check_refuses_unless_and_points_to_when() {
    // #149, item 1: rules take `when` only; `unless` is not a key, and the
    // error says to write the negation in `when` (gate.md).
    let result = check_text(&config_with(
        "[[rule]]\nid      = \"reads\"\ntools   = [\"github.*\"]\nverdict = \"allow\"\nunless  = \"args.n > 3\"\n",
    ));
    assert_invalid(&result, "callgate.toml", Some(10));
    assert!(result.stderr.contains("unless"), "{}", result.stderr);
    assert!(
        result.stderr.contains("when") && result.stderr.contains("gate.md"),
        "the error does not point to `when` and gate.md:\n{}",
        result.stderr
    );
}

#[test]
fn dx_001_check_refuses_user_variables_until_team_mode() {
    // #149, item 1: `user.*` is team mode (Phase 4), refused until then.
    let result = check_text(&config_with(
        "[[rule]]\nid      = \"team\"\ntools   = [\"github.*\"]\nverdict = \"allow\"\nwhen    = 'user.id == \"u1\"'\n",
    ));
    assert_invalid(&result, "callgate.toml", Some(10));
    assert!(
        result.stderr.contains("Phase 4") && result.stderr.contains("gate.md"),
        "the error does not say `user` arrives with team mode in Phase 4 (gate.md):\n{}",
        result.stderr
    );
}

#[test]
fn dx_001_check_refuses_a_unicode_ambiguous_regex_escape() {
    // #149, item 3: BikroyBuddy's deny pattern `bkash-bonus\.com\b` lets
    // `bkash-bonus.comএ` through, since `\b` is Unicode-aware. `check`
    // refuses it at its position and names the escape.
    let result = check_text(&config_with(
        "[[rule]]\nid      = \"links\"\ntools   = [\"github.*\"]\nverdict = \"deny\"\nwhen    = 'args.url.matches(\"bkash-bonus\\\\.com\\\\b\")'\n",
    ));
    assert_invalid(&result, "callgate.toml", Some(10));
    assert!(
        result.stderr.contains(r"\b"),
        "the error does not name the escape:\n{}",
        result.stderr
    );
}

#[test]
fn gat_002_check_warns_about_a_case_insensitive_pattern() {
    // #150: `(?i)` folds case by Unicode's rules, so `check` warns about a
    // `matches()` pattern that sets the `i` flag, on stderr and in `--json`,
    // naming the rule and the pattern, and the config stays valid.
    let dir = tempfile::tempdir().expect("temporary directory");
    write(
        dir.path(),
        "callgate.toml",
        config_with(
            "[[rule]]\nid      = \"shop-only\"\ntools   = [\"github.*\"]\nverdict = \"deny\"\nwhen    = '!args.host.matches(\"(?i)^shop\\\\.test$\")'\n",
        ),
    );
    let text = callgate(dir.path(), &["check", "callgate.toml"]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    let warning = text
        .stderr
        .lines()
        .find(|line| line.contains("warning") && line.contains("`shop-only`"))
        .unwrap_or_else(|| panic!("no warning names the rule:\n{}", text.stderr));
    assert!(
        crate::support::names_position(warning, "callgate.toml", 10),
        "{warning}"
    );
    assert!(
        warning.contains("`i` flag") && warning.contains("(?i)^shop"),
        "{warning}"
    );

    let json = callgate(dir.path(), &["check", "callgate.toml", "--json"]);
    assert_eq!(json.code, Some(0), "{}", json.stderr);
    let document: serde_json::Value =
        serde_json::from_str(&json.stdout).expect("one JSON document");
    assert_eq!(document["valid"], serde_json::json!(true), "{document}");
    let warnings = document["warnings"].as_array().expect("warnings");
    assert!(
        warnings.iter().any(|w| {
            let message = w["message"].as_str().unwrap_or_default();
            message.contains("`shop-only`") && message.contains("`i` flag") && w["line"] == 10
        }),
        "--json has no warning about the pattern: {document}"
    );
}

/// #177: every TOML example in the README and in config.md passes
/// `callgate check` (a fragment without `version` is checked with it), so
/// what a reader copies from them loads.
#[test]
fn dx_001_the_readme_and_config_md_examples_check() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut wrong = Vec::new();
    for doc in ["README.md", "docs/reference/config.md"] {
        let text = std::fs::read_to_string(docs.join(doc)).expect(doc);
        let mut rest = text.as_str();
        while let Some(start) = rest.find("```toml\n") {
            let block = &rest[start + "```toml\n".len()..];
            let end = block.find("```").expect("the end of the block");
            let example = &block[..end];
            let config = if example.contains("version = ") {
                example.to_owned()
            } else {
                format!("version = 1\n\n{example}")
            };
            let run = check_text(&config);
            if run.code != Some(0) {
                wrong.push(format!("{doc}:\n{example}\n{}", run.stderr));
            }
            rest = &block[end..];
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
