//! CRD-001: the `file` backend (development only) reads a TOML file of
//! `name = "value"` pairs, and refuses to start if group or others can read
//! it. It is read-only.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use callgate_secrets::{ExposeSecret, FileStore, SecretName, SecretStore, SecretString};
use rstest::rstest;

fn name(text: &str) -> SecretName {
    SecretName::parse(text).expect("a valid name")
}

/// Writes `secrets.toml` with `contents` and `mode` in a new directory.
fn secrets_file(contents: &str, mode: u32) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("secrets.toml");
    std::fs::write(&path, contents).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    (dir, path)
}

const SECRETS: &str =
    "github-readonly = \"ghp-CANARY-file\"\n\"callgate.journal-mac\" = \"bWFj-CANARY\"\n";

#[rstest]
#[case::owner_read_write(0o600)]
#[case::owner_read_only(0o400)]
#[case::owner_all(0o700)]
#[tokio::test]
async fn crd_001_file_backend_reads_a_private_file(#[case] mode: u32) {
    let (_dir, path) = secrets_file(SECRETS, mode);

    let store = FileStore::open(&path).expect("a private file opens");
    let github = store
        .get(&name("github-readonly"), None)
        .await
        .expect("present");
    let mac = store
        .get(&name("callgate.journal-mac"), None)
        .await
        .expect("present");

    assert_eq!(github.expose_secret(), "ghp-CANARY-file");
    assert_eq!(mac.expose_secret(), "bWFj-CANARY");
    assert_eq!(store.backend(), "file");
}

#[rstest]
#[case::group_read(0o640)]
#[case::other_read(0o604)]
#[case::world_read(0o644)]
#[case::group_write(0o620)]
#[case::other_execute(0o601)]
fn crd_001_file_backend_refuses_a_file_others_can_access(#[case] mode: u32) {
    let (_dir, path) = secrets_file(SECRETS, mode);

    let error = FileStore::open(&path).expect_err("an exposed secrets file");
    let text = error.to_string();

    assert_eq!(error.code(), "insecure_file");
    assert!(
        text.contains(&path.display().to_string()),
        "names the file: {text}"
    );
    assert!(text.contains("chmod 600"), "names the fix: {text}");
    assert!(!text.contains("CANARY"), "shows a value: {text}");
}

#[tokio::test]
async fn crd_001_a_missing_file_secret_names_the_secret_the_file_and_the_fix() {
    let (_dir, path) = secrets_file(SECRETS, 0o600);
    let store = FileStore::open(&path).expect("opens");

    let error = store
        .get(&name("linear-token"), None)
        .await
        .expect_err("missing");
    let text = error.to_string();

    assert_eq!(error.code(), "secret_missing");
    for needle in ["linear-token", "file", &path.display().to_string()] {
        assert!(text.contains(needle), "the error names {needle:?}: {text}");
    }
    assert!(!text.contains("CANARY"), "shows a value: {text}");
}

/// #180: the line the hint for a missing secret gives, written into the
/// file with a value, makes that secret readable, whatever valid name it
/// has. Unquoted, a name with a `.` is a TOML dotted key (a table), which
/// breaks the whole file.
#[rstest]
#[case::dot("callgate.journal-mac")]
#[case::dots_dashes_underscores("a.b-c_d.e")]
#[case::dash("linear-token")]
#[case::underscore("my_token")]
#[case::digits("0day")]
#[case::longest("x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.")]
#[tokio::test]
async fn crd_001_the_hint_for_a_missing_secret_is_a_line_that_adds_it(#[case] text: &str) {
    let (_dir, path) = secrets_file("", 0o600);
    let store = FileStore::open(&path).expect("an empty file opens");
    let message = store
        .get(&name(text), None)
        .await
        .expect_err("missing")
        .to_string();
    let line = message
        .split_once("add a line `")
        .and_then(|(_, rest)| rest.split_once('`'))
        .map(|(line, _)| line)
        .unwrap_or_else(|| panic!("no line to add in: {message}"));

    std::fs::write(
        &path,
        format!("{}\n", line.replace('…', "value-CANARY-180")),
    )
    .expect("write");

    let store = FileStore::open(&path).unwrap_or_else(|e| panic!("{line:?} breaks the file: {e}"));
    let value = store
        .get(&name(text), None)
        .await
        .unwrap_or_else(|e| panic!("{line:?} does not add `{text}`: {e}"));
    assert_eq!(value.expose_secret(), "value-CANARY-180");
}

#[rstest]
#[case::unterminated_string("github-readonly = \"ghp-CANARY-broken\n", "line 1")]
#[case::not_a_string("github-readonly = 12345\n", "github-readonly")]
#[case::table("[github]\ntoken = \"ghp-CANARY-table\"\n", "github")]
#[case::invalid_name("GitHub = \"ghp-CANARY-name\"\n", "GitHub")]
fn crd_001_a_bad_secrets_file_is_refused_without_quoting_values(
    #[case] contents: &str,
    #[case] needle: &str,
) {
    let (_dir, path) = secrets_file(contents, 0o600);

    let error = FileStore::open(&path).expect_err("a bad file");
    let text = error.to_string();

    assert_eq!(error.code(), "invalid_file");
    assert!(
        text.contains(&path.display().to_string()),
        "names the file: {text}"
    );
    assert!(text.contains(needle), "points at {needle:?}: {text}");
    assert!(!text.contains("CANARY"), "quotes a value: {text}");
}

#[tokio::test]
async fn crd_001_file_backend_is_read_only() {
    let (_dir, path) = secrets_file(SECRETS, 0o600);
    let store = FileStore::open(&path).expect("opens");
    let before = std::fs::read(&path).expect("read");

    let put = store
        .put(
            &name("new-one"),
            None,
            SecretString::from("x-CANARY".to_owned()),
        )
        .await
        .expect_err("cannot write");
    let delete = store
        .delete(&name("github-readonly"), None)
        .await
        .expect_err("cannot delete");

    assert_eq!(put.code(), "read_only");
    assert_eq!(delete.code(), "read_only");
    assert_eq!(
        std::fs::read(&path).expect("read"),
        before,
        "the file changed"
    );
}

#[test]
fn crd_001_a_missing_secrets_file_is_an_error_naming_it() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("secrets.toml");

    let error = FileStore::open(&path).expect_err("no file");

    assert!(
        error.to_string().contains(&path.display().to_string()),
        "{error}"
    );
    assert!(!Path::new(&path).exists());
}

/// #34: the file backend refuses short values too, at open or at use,
/// naming the secret and never the value.
#[tokio::test]
async fn crd_001_file_values_shorter_than_four_characters_are_refused() {
    let (_dir, path) = secrets_file("short = \"a9z\"\npin = \"4821\"\n", 0o600);

    let error = match FileStore::open(&path) {
        Err(error) => error,
        Ok(store) => store
            .get(&name("short"), None)
            .await
            .expect_err("3 characters is refused"),
    };
    let text = error.to_string();

    assert!(text.contains("short"), "{text}");
    assert!(!text.contains("a9z"), "the error shows the value: {text}");
}
