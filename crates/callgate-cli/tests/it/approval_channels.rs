//! APP-005 (#217), criterion 7 and the rulings on #217: `[approvals]
//! channels` and `timeout` take effect, and `check` holds the channels'
//! configuration to the rules.
//!
//! - `channels` names `terminal`, `mcp` and `callback` from Phase 2;
//!   `webhook` and `web` are refused until their phases, and any other name
//!   is refused.
//! - `[approvals.callback]`: `url` is `http` or `https` to a literal loopback
//!   address (`127.0.0.0/8`, `[::1]`); a host name, `localhost` included, is
//!   refused with a hint to write `127.0.0.1`. `listen` is a loopback
//!   `<address>:<port>`, required when `channels` includes `callback`, and so
//!   is `secret`, a `secret:<name>` reference.
//! - `check` warns when the policy can ask and no channel is listed.
//! - `init` writes `channels = ["mcp", "terminal"]` into the configs it
//!   creates.
//! - config.md's `channels` and `timeout` rows lose "Not in effect yet", and
//!   `[approvals.callback]`'s keys get rows.

use std::path::Path;

use serde_json::json;

use crate::support::{
    Run, assert_invalid, assert_mentions, assert_valid, assert_valid_with_warnings_saying,
    callgate, callgate_with_env,
};

/// A rule that asks, so approvals are in use.
const ASK: &str = "[[rule]]\nid = \"refunds\"\ntools = [\"svc.refund\"]\nverdict = \"ask\"\n";

/// `check` of `version = 1`, a server, `ASK` and then `rest`.
fn check(rest: &str) -> Run {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        dir.path().join("callgate.toml"),
        format!("version = 1\n\n[server.svc]\ncommand = \"svc\"\n\n{ASK}\n{rest}"),
    )
    .expect("write");
    callgate(dir.path(), &["check", "callgate.toml"])
}

/// The line `rest` starts on in [`check`]'s file.
const REST_LINE: u32 = 11;

const CALLBACK: &str = "[approvals.callback]\nurl = \"http://127.0.0.1:8090/approvals\"\n\
                        listen = \"127.0.0.1:8091\"\nsecret = \"secret:approvals-callback\"\n";

#[test]
fn app_005_check_accepts_the_phase_2_channels_and_puts_them_in_effect() {
    for channels in [
        "[\"terminal\"]",
        "[\"mcp\"]",
        "[\"mcp\", \"terminal\"]",
        "[\"terminal\", \"mcp\", \"callback\"]",
    ] {
        let run = check(&format!(
            "[approvals]\nchannels = {channels}\ntimeout = \"2m\"\n\n{CALLBACK}"
        ));
        // Valid, with no "has no effect until APP-005" warning.
        assert_valid(&run, "callgate.toml");
    }
}

#[test]
fn app_005_check_refuses_a_channel_it_does_not_know_or_that_comes_later() {
    for (channel, word) in [
        ("email", "email"),
        ("slack", "slack"),
        ("webhook", "Phase 4"),
        ("web", "Phase 5"),
    ] {
        let run = check(&format!("[approvals]\nchannels = [\"{channel}\"]\n"));
        assert_invalid(&run, "callgate.toml", Some(REST_LINE + 1));
        assert_mentions(&run.stderr, &[word]);
    }
}

#[test]
fn app_005_check_refuses_a_callback_url_that_is_not_a_loopback_literal() {
    let with_url = |url: &str| {
        check(&format!(
            "[approvals]\nchannels = [\"callback\"]\n\n[approvals.callback]\nurl = {url:?}\n\
             listen = \"127.0.0.1:8091\"\nsecret = \"secret:approvals-callback\"\n"
        ))
    };
    for url in [
        "http://127.0.0.1:8090/approvals",
        "https://127.0.0.1:8443/approvals",
        "http://127.8.9.10/approvals",
        "http://[::1]:8090/approvals",
    ] {
        assert_valid(&with_url(url), "callgate.toml");
    }
    // `localhost` is refused, with the hint to write the address.
    let run = with_url("http://localhost:8090/approvals");
    assert_invalid(&run, "callgate.toml", Some(REST_LINE + 4));
    assert_mentions(&run.stderr, &["localhost", "127.0.0.1"]);
    for url in [
        "https://approvals.example.com/hook",
        "http://10.0.0.7:8090/approvals",
        "http://192.168.1.20/approvals",
        "http://0.0.0.0:8090/approvals",
        "ftp://127.0.0.1/approvals",
        "http://user:pass@127.0.0.1/approvals",
        "not a url",
    ] {
        let run = with_url(url);
        assert_invalid(&run, "callgate.toml", Some(REST_LINE + 4));
        assert_mentions(&run.stderr, &["url"]);
    }
}

#[test]
fn app_005_check_refuses_a_listen_address_that_is_not_loopback() {
    let with_listen = |listen: &str| {
        check(&format!(
            "[approvals]\nchannels = [\"callback\"]\n\n[approvals.callback]\n\
             url = \"http://127.0.0.1:8090/approvals\"\nlisten = {listen:?}\n\
             secret = \"secret:approvals-callback\"\n"
        ))
    };
    for listen in ["127.0.0.1:8091", "127.0.0.2:8091", "[::1]:8091"] {
        assert_valid(&with_listen(listen), "callgate.toml");
    }
    for listen in [
        "0.0.0.0:8091",
        "[::]:8091",
        "192.168.1.20:8091",
        "localhost:8091",
        "127.0.0.1",
        "127.0.0.1:99999",
    ] {
        let run = with_listen(listen);
        assert_invalid(&run, "callgate.toml", Some(REST_LINE + 5));
        assert_mentions(&run.stderr, &["listen"]);
    }
}

#[test]
fn app_005_check_needs_listen_and_secret_for_the_callback() {
    // Without the table at all.
    let run = check("[approvals]\nchannels = [\"callback\"]\n");
    assert_invalid(&run, "callgate.toml", None);
    assert_mentions(&run.stderr, &["approvals.callback"]);
    // Each key missing in turn.
    for (missing, keep) in [
        (
            "listen",
            "url = \"http://127.0.0.1:8090/a\"\nsecret = \"secret:cb\"\n",
        ),
        (
            "secret",
            "url = \"http://127.0.0.1:8090/a\"\nlisten = \"127.0.0.1:8091\"\n",
        ),
        (
            "url",
            "listen = \"127.0.0.1:8091\"\nsecret = \"secret:cb\"\n",
        ),
    ] {
        let run = check(&format!(
            "[approvals]\nchannels = [\"callback\"]\n\n[approvals.callback]\n{keep}"
        ));
        assert_invalid(&run, "callgate.toml", None);
        assert_mentions(&run.stderr, &[missing]);
    }
    // The secret is a reference, never a value in the file.
    let run = check(
        "[approvals]\nchannels = [\"callback\"]\n\n[approvals.callback]\n\
         url = \"http://127.0.0.1:8090/a\"\nlisten = \"127.0.0.1:8091\"\nsecret = \"hunter2-literal\"\n",
    );
    assert_invalid(&run, "callgate.toml", Some(REST_LINE + 6));
    assert_mentions(&run.stderr, &["secret:"]);
    assert!(
        !run.stderr.contains("hunter2-literal"),
        "check repeated the literal secret: {}",
        run.stderr
    );
}

#[test]
fn app_005_check_warns_when_the_policy_can_ask_and_no_channel_is_listed() {
    // With an `ask` rule and no channel, every ask is `approval_unavailable`
    // at once (ruling 2): legal, but worth a warning, at the rule's
    // `verdict = "ask"` (line 9).
    assert_valid_with_warnings_saying(
        &check(""),
        "callgate.toml",
        &[("callgate.toml", 9, "channels")],
    );
    assert_valid_with_warnings_saying(
        &check("[approvals]\nchannels = []\n"),
        "callgate.toml",
        &[("callgate.toml", 9, "channels")],
    );
    // A channel listed: no warning.
    assert_valid(
        &check("[approvals]\nchannels = [\"terminal\"]\n"),
        "callgate.toml",
    );
}

#[test]
fn app_005_init_writes_the_mcp_and_terminal_channels() {
    let home = tempfile::tempdir().expect("home");
    let project = tempfile::tempdir().expect("project");
    let claude = json!({"mcpServers": {"svc": {"command": "/bin/true", "args": []}}});
    std::fs::write(
        home.path().join(".claude.json"),
        serde_json::to_vec_pretty(&claude).expect("json"),
    )
    .expect("write");
    let config = project.path().join("callgate.toml");
    let given = config.display().to_string();
    let run = callgate_with_env(
        project.path(),
        home.path(),
        &[("CALLGATE_TEST_KEYCHAIN", "mock")],
        &["init", "--config", &given],
    );
    assert_eq!(run.code, Some(0), "init: {}", run.stderr);
    let written = std::fs::read_to_string(&config).expect("init wrote the config");
    // In the [approvals] table, before the next table.
    let channels = written
        .lines()
        .skip_while(|line| line.trim() != "[approvals]")
        .skip(1)
        .take_while(|line| !line.trim_start().starts_with('['))
        .find(|line| line.trim_start().starts_with("channels"))
        .unwrap_or_else(|| panic!("init wrote no [approvals] channels:\n{written}"));
    let value = channels
        .split_once('=')
        .map(|(_, value)| value.split('#').next().unwrap_or_default().trim())
        .unwrap_or_default();
    assert_eq!(value, r#"["mcp", "terminal"]"#, "{written}");
}

fn config_md() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/config.md"),
    )
    .expect("config.md")
}

#[test]
fn app_005_config_md_puts_the_channels_in_effect() {
    let doc = config_md();
    for key in ["channels", "timeout"] {
        let row = doc
            .lines()
            .find(|line| line.starts_with(&format!("| `{key}` |")) && line.contains("APP-005"))
            .or_else(|| {
                doc.lines()
                    .skip_while(|line| *line != "## `[approvals]`")
                    .find(|line| line.starts_with(&format!("| `{key}` |")))
            })
            .unwrap_or_else(|| panic!("config.md has no `{key}` row under [approvals]"));
        assert!(
            !row.contains("Not in effect yet"),
            "`{key}` in [approvals] is still not in effect: {row}"
        );
    }
    for key in ["url", "listen", "secret"] {
        assert!(
            doc.lines()
                .skip_while(|line| !line.starts_with("## `[approvals.callback]`")
                    && !line.starts_with("### `[approvals.callback]`"))
                .any(|line| line.starts_with(&format!("| `{key}` |"))),
            "config.md has no [approvals.callback] table with a `{key}` row"
        );
    }
}
