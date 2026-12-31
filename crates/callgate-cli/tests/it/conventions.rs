//! DX-001 (#40): conventions every Phase 1 command shares. Config
//! discovery, `--json`, `--quiet`, `--color` and `NO_COLOR`, exit codes, help,
//! and "no surprises": a command that does not need the network or secrets
//! never touches them.

use std::net::TcpListener;
use std::path::Path;

use crate::support::{Run, callgate, callgate_with_env};

/// Every command the binary offers, found from `callgate --help` and each
/// command's own help, recursively: the conventions apply to a command as
/// soon as it exists. DX-001's Phase 1 list is `init`, `serve`, `doctor`,
/// `tools list|search|show`, `runs list|show`, `secrets set|list|rm` and
/// `check`; each feature's own tests check that its command exists. Each
/// entry is the command's words and whether it has subcommands.
pub(crate) fn commands() -> Vec<(Vec<String>, bool)> {
    let dir = tempfile::tempdir().expect("dir");
    let mut found = Vec::new();
    let mut queue: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(command) = queue.pop() {
        let mut words: Vec<&str> = command.iter().map(String::as_str).collect();
        words.push("--help");
        let result = callgate(dir.path(), &words);
        assert_eq!(
            result.code,
            Some(0),
            "callgate {}:\n{}",
            words.join(" "),
            result.stderr
        );
        let subcommands = listed_subcommands(&result.stdout);
        if !command.is_empty() {
            found.push((command.clone(), !subcommands.is_empty()));
        }
        for sub in subcommands {
            let mut next = command.clone();
            next.push(sub);
            queue.push(next);
        }
    }
    found.sort();
    let names: Vec<String> = found.iter().map(|(c, _)| c.join(" ")).collect();
    for expected in [
        "bench run",
        "bench report",
        "check",
        "secrets set",
        "secrets list",
        "secrets rm",
        "tools list",
        "tools search",
        "tools show",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "callgate --help does not offer `{expected}`: {names:?}"
        );
    }
    found
}

/// The commands a help text lists under `Commands:`, without `help`.
fn listed_subcommands(help: &str) -> Vec<String> {
    help.lines()
        .skip_while(|line| line.trim() != "Commands:")
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| *name != "help")
        .map(str::to_owned)
        .collect()
}

const VALID: &str = "version = 1\n";
const INVALID: &str = "version = 1\nnot valid toml = \n";

fn write(dir: &Path, name: &str, contents: &str) {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(path, contents).expect("write");
}

fn args<'a>(command: &[&'a str], extra: &[&'a str]) -> Vec<&'a str> {
    command.iter().chain(extra).copied().collect()
}

#[test]
fn dx_001_every_command_has_help_with_the_shared_flags() {
    let dir = tempfile::tempdir().expect("dir");
    for (command, group) in commands() {
        if group {
            continue;
        }
        let words: Vec<&str> = command.iter().map(String::as_str).collect();
        let result = callgate(dir.path(), &args(&words, &["--help"]));
        let name = command.join(" ");
        for flag in ["--json", "--quiet", "--color"] {
            assert!(
                result.stdout.contains(flag),
                "callgate {name} --help does not mention {flag}:\n{}",
                result.stdout
            );
        }
        insta::assert_snapshot!(format!("help_{}", command.join("_")), result.stdout);
    }
}

/// Commands whose arguments after their name are another program's
/// (#40: everything after `bench run` or `bench report` goes to the
/// harness unchanged). An unknown flag of the wrapper's own comes before
/// the name.
const PASSED_ON: [&str; 2] = ["bench run", "bench report"];

#[test]
fn dx_001_an_unknown_flag_is_a_usage_error_on_every_command() {
    let dir = tempfile::tempdir().expect("dir");
    for (command, _) in commands() {
        let mut words: Vec<&str> = command.iter().map(String::as_str).collect();
        if PASSED_ON.contains(&command.join(" ").as_str()) {
            words.insert(words.len() - 1, "--no-such-flag");
        } else {
            words.push("--no-such-flag");
        }
        let result = callgate(dir.path(), &words);
        assert_eq!(
            result.code,
            Some(2),
            "callgate {} --no-such-flag:\n{}",
            command.join(" "),
            result.stderr
        );
    }
}

// --- config discovery: --config, CALLGATE_CONFIG, ./callgate.toml, the user file

/// `callgate secrets list` in `project` with `home`: every candidate config is
/// invalid, so the error names the one that was read. (Any command that
/// reads the config discovers it the same way; `secrets list` is the first
/// that does.) Linux only, like the test that uses it.
#[cfg(target_os = "linux")]
fn discovery(project: &Path, home: &Path, env: &[(&str, &str)], extra: &[&str]) -> Run {
    callgate_with_env(project, home, env, &args(&["secrets", "list"], extra))
}

#[cfg(target_os = "linux")]
#[test]
fn dx_001_config_discovery_order() {
    let project = tempfile::tempdir().expect("project");
    let home = tempfile::tempdir().expect("home");
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    let flag = elsewhere.path().join("from-flag.toml");
    let env = elsewhere.path().join("from-env.toml");
    write(elsewhere.path(), "from-flag.toml", INVALID);
    write(elsewhere.path(), "from-env.toml", INVALID);
    write(project.path(), "callgate.toml", INVALID);
    write(home.path(), ".config/callgate/callgate.toml", INVALID);
    let env_value = env.display().to_string();
    let with_env = [("CALLGATE_CONFIG", env_value.as_str())];
    let flag_value = flag.display().to_string();

    let cases = [
        (
            "from-flag.toml",
            discovery(
                project.path(),
                home.path(),
                &with_env,
                &["--config", &flag_value],
            ),
        ),
        (
            "from-env.toml",
            discovery(project.path(), home.path(), &with_env, &[]),
        ),
        (
            // `./callgate.toml` or the absolute path: either names this file.
            "callgate.toml",
            discovery(project.path(), home.path(), &[], &[]),
        ),
    ];
    for (expected, result) in &cases {
        assert_eq!(result.code, Some(1), "{expected}: {}", result.stderr);
        assert!(
            result.stderr.contains(expected),
            "expected {expected} to be read:\n{}",
            result.stderr
        );
        for other in ["from-flag.toml", "from-env.toml", ".config/callgate"] {
            assert!(
                *expected == other || !result.stderr.contains(other),
                "expected {expected} to be read, not {other}:\n{}",
                result.stderr
            );
        }
    }

    std::fs::remove_file(project.path().join("callgate.toml")).expect("remove");
    let user = discovery(project.path(), home.path(), &[], &[]);
    assert_eq!(user.code, Some(1), "{}", user.stderr);
    assert!(
        user.stderr.contains(".config/callgate/callgate.toml"),
        "expected the user config to be read:\n{}",
        user.stderr
    );

    // With no config anywhere, `secrets` uses its defaults (CRD-001); the
    // commands that need a config (`serve`, `tools`) test that case.
}

#[test]
fn dx_001_check_keeps_its_explicit_argument_and_ignores_callgate_config() {
    let project = tempfile::tempdir().expect("project");
    let home = tempfile::tempdir().expect("home");
    write(project.path(), "other.toml", VALID);
    let other = project.path().join("other.toml").display().to_string();

    let result = callgate_with_env(
        project.path(),
        home.path(),
        &[("CALLGATE_CONFIG", &other)],
        &["check"],
    );

    assert_eq!(
        result.code,
        Some(1),
        "check read CALLGATE_CONFIG:\n{}{}",
        result.stdout,
        result.stderr
    );
}

// --- output conventions ----------------------------------------------------------

#[test]
fn dx_001_json_prints_one_document_on_stdout() {
    let dir = tempfile::tempdir().expect("dir");
    write(dir.path(), "good.toml", VALID);
    write(dir.path(), "bad.toml", INVALID);

    for (file, code) in [("good.toml", 0), ("bad.toml", 1)] {
        let result = callgate(dir.path(), &["check", file, "--json"]);
        assert_eq!(result.code, Some(code), "{file}: {}", result.stderr);
        let mut documents =
            serde_json::Deserializer::from_str(&result.stdout).into_iter::<serde_json::Value>();
        let first = documents.next().expect("a JSON document");
        assert!(
            first.is_ok(),
            "{file}: stdout is not JSON:\n{}",
            result.stdout
        );
        assert!(
            documents.next().is_none(),
            "{file}: more than one document:\n{}",
            result.stdout
        );
    }
}

#[test]
fn dx_001_quiet_prints_nothing_on_success() {
    let dir = tempfile::tempdir().expect("dir");
    write(dir.path(), "good.toml", VALID);
    write(dir.path(), "bad.toml", INVALID);

    let good = callgate(dir.path(), &["check", "good.toml", "--quiet"]);
    let bad = callgate(dir.path(), &["check", "bad.toml", "--quiet"]);

    assert_eq!(good.code, Some(0), "{}", good.stderr);
    assert_eq!(good.stdout, "", "--quiet printed on success");
    assert_eq!(bad.code, Some(1));
    assert!(!bad.stderr.is_empty(), "--quiet hid the error");
}

#[test]
fn dx_001_color_follows_the_flag_and_no_color() {
    let dir = tempfile::tempdir().expect("dir");
    write(dir.path(), "bad.toml", INVALID);
    let has_color = |run: &Run| run.stderr.contains('\u{1b}');

    // The test environment sets NO_COLOR=1.
    let auto = callgate(dir.path(), &["check", "bad.toml", "--color", "auto"]);
    let never = callgate(dir.path(), &["check", "bad.toml", "--color", "never"]);
    let always = callgate(dir.path(), &["check", "bad.toml", "--color", "always"]);
    let bogus = callgate(dir.path(), &["check", "bad.toml", "--color", "sometimes"]);

    assert!(!has_color(&auto), "NO_COLOR was ignored:\n{}", auto.stderr);
    assert!(!has_color(&never), "{}", never.stderr);
    assert!(
        has_color(&always),
        "--color always printed no color:\n{}",
        always.stderr
    );
    assert_eq!(bogus.code, Some(2), "{}", bogus.stderr);
}

// --- no surprises ------------------------------------------------------------------

/// A config whose stdio server leaves a file behind if it is ever started,
/// whose HTTP server is a listener that notices any connection, and whose
/// secrets do not exist.
#[cfg(unix)]
struct Tripwires {
    dir: tempfile::TempDir,
    home: tempfile::TempDir,
    marker: std::path::PathBuf,
    listener: TcpListener,
}

#[cfg(unix)]
impl Tripwires {
    fn new() -> Tripwires {
        let dir = tempfile::tempdir().expect("dir");
        let home = tempfile::tempdir().expect("home");
        let marker = dir.path().join("server-started");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("address").port();
        write(
            dir.path(),
            "callgate.toml",
            &format!(
                "version = 1\n\n[server.local]\ncommand = \"/bin/sh\"\nargs = [\"-c\", \"touch {}\"]\nenv = {{ TOKEN = \"secret:not-set-anywhere\" }}\n\n[server.remote]\nurl = \"http://127.0.0.1:{port}/mcp\"\nauth = \"secret:also-missing\"\n",
                marker.display()
            ),
        );
        Tripwires {
            dir,
            home,
            marker,
            listener,
        }
    }

    #[track_caller]
    fn assert_untouched(&self, what: &str) {
        assert!(!self.marker.exists(), "{what} started a server");
        assert!(
            self.listener.accept().is_err(),
            "{what} connected to a server"
        );
    }
}

#[cfg(unix)]
#[test]
fn dx_001_commands_that_need_no_network_or_secrets_touch_neither() {
    let wires = Tripwires::new();
    // `check`, `--version`, and the help of every command. JRN-002's tests add
    // `runs list`, which needs neither either.
    let mut runs: Vec<Vec<String>> = vec![vec!["check".into()], vec!["--version".into()]];
    for (mut command, _) in commands() {
        command.push("--help".into());
        runs.push(command);
    }
    for command in &runs {
        let command: Vec<&str> = command.iter().map(String::as_str).collect();
        let command = command.as_slice();
        let result = callgate_with_env(wires.dir.path(), wires.home.path(), &[], command);
        assert!(
            result.code == Some(0),
            "callgate {} failed:\n{}",
            command.join(" "),
            result.stderr
        );
        wires.assert_untouched(&format!("callgate {}", command.join(" ")));
        assert!(
            !result.stderr.contains("not-set-anywhere"),
            "{} resolved a secret",
            command.join(" ")
        );
    }
}

/// `check` and the gate must agree: a condition the policy refuses at load
/// (GAT-002: no clock, no comprehensions, only the context variables) is an
/// error for `check` too, or a config passes `check` and then fails to
/// serve. Found while planning the Phase 1 gate with BikroyBuddy, whose CI
/// relies on `callgate check`.
#[test]
fn dx_001_check_refuses_conditions_the_gate_refuses() {
    let dir = tempfile::tempdir().expect("dir");
    for (when, needle) in [
        ("now() > 0", "now"),
        (r#"args.tags.exists(t, t == "x")"#, "comprehension"),
        (r#"user.id == "u_1""#, "user"),
    ] {
        write(
            dir.path(),
            "callgate.toml",
            &format!(
                "version = 1\n\n[server.shop]\nurl = \"https://shop.example/mcp\"\n\n[[rule]]\nid      = \"r\"\ntools   = [\"shop.chat_reply\"]\nwhen    = '{when}'\nverdict = \"deny\"\n"
            ),
        );
        let result = callgate(dir.path(), &["check", "callgate.toml"]);
        assert_eq!(
            result.code,
            Some(1),
            "{when}: check accepted it:\n{}{}",
            result.stdout,
            result.stderr
        );
        assert!(
            crate::support::names_position(&result.stderr, "callgate.toml", 9),
            "{when}: not reported at its line:\n{}",
            result.stderr
        );
        assert!(result.stderr.contains(needle), "{when}: {}", result.stderr);
    }
}

/// #31 (architect): `matches()` is supported with a string-literal pattern,
/// compiled at load by a linear-time engine with a size limit. A
/// non-literal pattern, a pattern that does not compile and one over the
/// size limit are load errors, in `check` exactly as in the gate.
#[test]
fn dx_001_check_matches_needs_a_literal_pattern_that_compiles() {
    let dir = tempfile::tempdir().expect("dir");
    let config = |when: &str| {
        format!(
            "version = 1\n\n[server.shop]\nurl = \"https://shop.example/mcp\"\n\n[[rule]]\nid      = \"links\"\ntools   = [\"shop.chat_reply\"]\nwhen    = '{when}'\nverdict = \"ask\"\n"
        )
    };
    // BikroyBuddy's link rule (bikroybuddy-v2 docs/architecture.md, `p1-links`),
    // with its closing `\b` written out (#149: `\b` is refused).
    let link = r#"args.text.matches("(?i)(https?://|www\\.|(^|[^@a-z0-9.-])[a-z0-9-]+(\\.[a-z0-9-]+)*\\.(com|net|org|info|biz|xyz|top|site|online|shop|store|link|click|live|app|io|me|co|bd|example)(?:[^a-z0-9_]|$))")"#;
    write(dir.path(), "callgate.toml", &config(link));
    let accepted = callgate(dir.path(), &["check", "callgate.toml"]);
    assert_eq!(
        accepted.code,
        Some(0),
        "a literal pattern was refused:\n{}",
        accepted.stderr
    );

    let huge = format!(
        r#"args.text.matches("{}")"#,
        "(a|b|c|d|e|f|g|h){1000}".repeat(20)
    );
    for (when, why) in [
        (
            "args.text.matches(args.pattern)",
            "a pattern taken from the arguments",
        ),
        (
            r#"args.text.matches("(unclosed")"#,
            "a pattern that does not compile",
        ),
        (huge.as_str(), "a pattern over the size limit"),
    ] {
        write(dir.path(), "callgate.toml", &config(when));
        let result = callgate(dir.path(), &["check", "callgate.toml"]);
        assert_eq!(
            result.code,
            Some(1),
            "{why} was accepted:\n{}{}",
            result.stdout,
            result.stderr
        );
        assert!(
            crate::support::names_position(&result.stderr, "callgate.toml", 9),
            "{why}: not reported at its line:\n{}",
            result.stderr
        );
        assert!(
            result.stderr.contains("matches"),
            "{why}: {}",
            result.stderr
        );
    }
}
