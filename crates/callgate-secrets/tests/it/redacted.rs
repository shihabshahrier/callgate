//! CRD-001: `Debug` and `Display` of every type that can hold a secret value
//! print `[redacted]`, never the value.

use callgate_secrets::{EnvStore, SecretName, SecretStore, SecretString};

const VALUE: &str = "ghp-CANARY-debug-0123456789";

#[tokio::test]
async fn crd_001_debug_never_shows_a_value() {
    let store = EnvStore::from_vars([(
        "CALLGATE_SECRET_GITHUB_READONLY".to_owned(),
        VALUE.to_owned(),
    )]);
    let name = SecretName::parse("github-readonly").expect("valid");
    let value = store.get(&name, None).await.expect("present");
    let direct = SecretString::from(VALUE.to_owned());

    for (what, text) in [
        ("the store", format!("{store:?}")),
        ("the store, pretty", format!("{store:#?}")),
        ("the value", format!("{value:?}")),
        ("a SecretString", format!("{direct:?}")),
        ("the name", format!("{name:?}")),
    ] {
        assert!(!text.contains("CANARY"), "{what} shows the value: {text}");
    }
    assert!(
        format!("{value:?}").to_lowercase().contains("redacted"),
        "{value:?}"
    );
}

#[cfg(unix)]
#[test]
fn crd_001_the_file_store_debug_never_shows_a_value() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("secrets.toml");
    std::fs::write(&path, format!("github-readonly = \"{VALUE}\"\n")).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    let store = callgate_secrets::FileStore::open(&path).expect("opens");

    assert!(!format!("{store:?}").contains("CANARY"), "{store:?}");
    assert!(!format!("{store:#?}").contains("CANARY"), "{store:#?}");
}
