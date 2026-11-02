//! CRD-001, part 2: the keychain backend through `callgate secrets`. Every
//! test uses the mock keychain (#32: `CALLGATE_TEST_KEYCHAIN=mock`, honoured
//! only in builds with the `test-hooks` feature), which keeps its entries
//! under the test's own home directory, so a `set`, a `list` and an `rm` in
//! separate processes see the same store and no test touches a real
//! keychain.

use std::path::Path;

use crate::support::{Run, callgate_with_env, callgate_with_stdin};

const MOCK: (&str, &str) = ("CALLGATE_TEST_KEYCHAIN", "mock");

/// A project with `callgate.toml` (keychain backend) and its own home.
struct Box_ {
    project: tempfile::TempDir,
    home: tempfile::TempDir,
}

impl Box_ {
    fn new(config: &str) -> Box_ {
        let project = tempfile::tempdir().expect("project");
        std::fs::write(project.path().join("callgate.toml"), config).expect("write");
        Box_ {
            project,
            home: tempfile::tempdir().expect("home"),
        }
    }

    fn keychain() -> Box_ {
        Box_::new("version = 1\n\n[secrets]\nbackend = \"keychain\"\n")
    }

    fn run(&self, args: &[&str]) -> Run {
        callgate_with_env(self.project.path(), self.home.path(), &[MOCK], args)
    }

    fn set(&self, name: &str, stdin: &str) -> Run {
        callgate_with_stdin(
            self.project.path(),
            self.home.path(),
            &[MOCK],
            &["secrets", "set", name],
            stdin,
        )
    }

    fn listed(&self) -> serde_json::Value {
        let result = self.run(&["secrets", "list", "--json"]);
        assert_eq!(result.code, Some(0), "{}", result.stderr);
        serde_json::from_str(&result.stdout).unwrap_or_else(|e| panic!("{e}: {}", result.stdout))
    }
}

fn never_printed(run: &Run, value: &str) {
    assert!(
        !run.stdout.contains(value),
        "printed on stdout:\n{}",
        run.stdout
    );
    assert!(
        !run.stderr.contains(value),
        "printed on stderr:\n{}",
        run.stderr
    );
}

#[test]
fn crd_001_keychain_set_list_rm_round_trip() {
    let b = Box_::keychain();

    let set = b.set("github-readonly", "ghp-CANARY-keychain-1\n");
    let listed = b.listed();
    let text_list = b.run(&["secrets", "list"]);
    let rm = b.run(&["secrets", "rm", "github-readonly"]);
    let after = b.listed();

    assert_eq!(set.code, Some(0), "{}", set.stderr);
    never_printed(&set, "CANARY");
    let listing = listed.to_string();
    assert!(
        listing.contains("github-readonly") && listing.contains("keychain"),
        "{listing}"
    );
    never_printed(&text_list, "CANARY");
    assert!(!listing.contains("CANARY"), "{listing}");
    assert_eq!(rm.code, Some(0), "{}", rm.stderr);
    assert!(!after.to_string().contains("github-readonly"), "{after}");
}

#[test]
fn crd_001_keychain_is_the_default_backend() {
    // No [secrets] section: the keychain (#32).
    let b = Box_::new("version = 1\n");

    let set = b.set("linear-token", "lin-CANARY-default\n");
    let listed = b.listed().to_string();

    assert_eq!(set.code, Some(0), "{}", set.stderr);
    assert!(
        listed.contains("linear-token") && listed.contains("keychain"),
        "{listed}"
    );
}

#[test]
fn crd_001_keychain_refuses_a_value_shorter_than_four_characters() {
    let b = Box_::keychain();

    let set = b.set("pin", "a9z\n");

    assert_eq!(set.code, Some(1), "{}", set.stderr);
    assert!(
        set.stderr.contains("pin") && set.stderr.contains('4'),
        "{}",
        set.stderr
    );
    never_printed(&set, "a9z");
    assert!(
        !b.listed().to_string().contains("\"pin\""),
        "a refused value was stored"
    );
}

#[test]
fn crd_001_keychain_refuses_an_empty_value_and_an_invalid_name() {
    let b = Box_::keychain();

    let empty = b.set("github-readonly", "");
    let bad_name = b.set("GitHub", "ghp-CANARY-name\n");

    assert_eq!(empty.code, Some(1), "an empty value: {}", empty.stderr);
    assert_ne!(bad_name.code, Some(0), "an invalid name was accepted");
    assert!(bad_name.stderr.contains("a-z0-9"), "{}", bad_name.stderr);
    never_printed(&bad_name, "CANARY");
}

#[test]
fn crd_001_keychain_rm_of_a_missing_secret_names_it() {
    let b = Box_::keychain();

    let rm = b.run(&["secrets", "rm", "never-set"]);

    assert_eq!(rm.code, Some(1), "{}", rm.stderr);
    assert!(rm.stderr.contains("never-set"), "{}", rm.stderr);
}

#[test]
fn crd_001_keychain_set_replaces_a_value_and_still_lists_it_once() {
    let b = Box_::keychain();

    b.set("github-readonly", "ghp-CANARY-first\n");
    let second = b.set("github-readonly", "ghp-CANARY-second\n");
    let listed = b.listed().to_string();

    assert_eq!(second.code, Some(0), "{}", second.stderr);
    assert_eq!(listed.matches("github-readonly").count(), 1, "{listed}");
}

#[test]
fn crd_001_the_mock_keychain_stays_inside_the_test_home() {
    let b = Box_::keychain();

    b.set("github-readonly", "ghp-CANARY-home\n");

    // Whatever the mock writes, it is under the test's home, and never in
    // the project directory.
    let in_project = walk(b.project.path());
    assert!(
        in_project.iter().all(|p| p.ends_with("callgate.toml")),
        "the mock wrote into the project: {in_project:?}"
    );
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

/// The one JSON document on `run`'s stdout (DX-001: `--json` prints one
/// document, on success and on failure).
fn document(run: &Run) -> serde_json::Value {
    let mut documents =
        serde_json::Deserializer::from_str(&run.stdout).into_iter::<serde_json::Value>();
    let first = documents
        .next()
        .unwrap_or_else(|| panic!("no JSON document on stdout:\n{}", run.stdout))
        .unwrap_or_else(|e| panic!("{e}:\n{}", run.stdout));
    assert!(
        documents.next().is_none(),
        "more than one document:\n{}",
        run.stdout
    );
    first
}

#[test]
fn crd_001_set_and_rm_print_one_json_document_with_json() {
    let b = Box_::keychain();

    let set = callgate_with_stdin(
        b.project.path(),
        b.home.path(),
        &[MOCK],
        &["secrets", "set", "github-readonly", "--json"],
        "ghp-CANARY-json-1\n",
    );
    let listed = b.listed();
    let rm = b.run(&["secrets", "rm", "github-readonly", "--json"]);

    assert_eq!(set.code, Some(0), "{}", set.stderr);
    assert_eq!(
        document(&set),
        serde_json::json!({"backend": "keychain", "name": "github-readonly", "action": "stored"})
    );
    never_printed(&set, "CANARY");
    assert!(
        listed.to_string().contains("github-readonly"),
        "`--json` after the name is the flag, not a value: {listed}"
    );
    assert_eq!(rm.code, Some(0), "{}", rm.stderr);
    assert_eq!(
        document(&rm),
        serde_json::json!({"backend": "keychain", "name": "github-readonly", "action": "removed"})
    );
}

#[test]
fn crd_001_set_and_rm_failures_with_json_are_one_json_document() {
    let b = Box_::keychain();

    let short = callgate_with_stdin(
        b.project.path(),
        b.home.path(),
        &[MOCK],
        &["secrets", "set", "github-readonly", "--json"],
        "zq9\n",
    );
    let missing = b.run(&["secrets", "rm", "ghost", "--json"]);

    for (run, name, code) in [
        (&short, "github-readonly", "value_too_short"),
        (&missing, "ghost", "secret_missing"),
    ] {
        assert_eq!(run.code, Some(1), "{name}: {}", run.stderr);
        let document = document(run);
        assert_eq!(document["backend"], "keychain", "{document}");
        assert_eq!(document["name"], name, "{document}");
        assert_eq!(document["error"]["code"], code, "{document}");
        assert!(
            document["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains(name)),
            "the message names the secret: {document}"
        );
        assert!(
            !run.stderr.is_empty(),
            "{name}: the message for people stays on stderr"
        );
    }
    never_printed(&short, "zq9");
}
