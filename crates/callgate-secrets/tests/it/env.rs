//! CRD-001: the `env` backend reads `CALLGATE_SECRET_<NAME>` (upper case,
//! `-` and `.` become `_`). It is read-only.

use callgate_secrets::{
    EnvStore, ExposeSecret, SecretName, SecretStore, SecretString, env_var_name,
};
use rstest::rstest;

fn name(text: &str) -> SecretName {
    SecretName::parse(text).expect("a valid name")
}

fn store(vars: &[(&str, &str)]) -> EnvStore {
    EnvStore::from_vars(vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())))
}

#[rstest]
#[case("github-readonly", "CALLGATE_SECRET_GITHUB_READONLY")]
#[case("callgate.journal-mac", "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC")]
#[case("bikroy_buddy", "CALLGATE_SECRET_BIKROY_BUDDY")]
#[case("2fa", "CALLGATE_SECRET_2FA")]
fn crd_001_env_variable_names(#[case] secret: &str, #[case] variable: &str) {
    assert_eq!(env_var_name(&name(secret)), variable);
}

#[tokio::test]
async fn crd_001_env_backend_reads_its_variable() {
    let store = store(&[
        ("CALLGATE_SECRET_GITHUB_READONLY", "ghp-CANARY-env"),
        ("GITHUB_READONLY", "not-this-one"),
    ]);

    let value = store
        .get(&name("github-readonly"), None)
        .await
        .expect("present");

    assert_eq!(value.expose_secret(), "ghp-CANARY-env");
    assert_eq!(store.backend(), "env");
}

#[tokio::test]
async fn crd_001_env_backend_ignores_variables_without_the_prefix() {
    let store = store(&[("GITHUB_READONLY", "ghp-CANARY-env")]);

    let error = store
        .get(&name("github-readonly"), None)
        .await
        .expect_err("missing");

    assert_eq!(error.code(), "secret_missing");
}

#[tokio::test]
async fn crd_001_a_missing_env_secret_names_the_secret_the_backend_and_the_fix() {
    let store = store(&[("CALLGATE_SECRET_OTHER", "ghp-CANARY-other")]);

    let error = store
        .get(&name("github-readonly"), None)
        .await
        .expect_err("missing");
    let text = error.to_string();

    assert_eq!(error.code(), "secret_missing");
    for needle in ["github-readonly", "env", "CALLGATE_SECRET_GITHUB_READONLY"] {
        assert!(text.contains(needle), "the error names {needle:?}: {text}");
    }
    assert!(!text.contains("CANARY"), "the error shows a value: {text}");
}

#[tokio::test]
async fn crd_001_env_backend_is_read_only() {
    let store = store(&[("CALLGATE_SECRET_GITHUB_READONLY", "ghp-CANARY-env")]);
    let secret = name("github-readonly");

    let put = store
        .put(&secret, None, SecretString::from("new-CANARY".to_owned()))
        .await
        .expect_err("cannot write");
    let delete = store
        .delete(&secret, None)
        .await
        .expect_err("cannot delete");

    assert_eq!(put.code(), "read_only");
    assert_eq!(delete.code(), "read_only");
    assert!(put.to_string().contains("env"), "{put}");
    assert!(!put.to_string().contains("CANARY"), "{put}");
    let still = store.get(&secret, None).await.expect("unchanged");
    assert_eq!(still.expose_secret(), "ghp-CANARY-env");
}

/// #34 (architect): a value shorter than 4 characters is refused when it is
/// loaded, naming the secret and never the value; 4 characters is accepted.
#[tokio::test]
async fn crd_001_env_values_shorter_than_four_characters_are_refused() {
    let store = store(&[
        ("CALLGATE_SECRET_PIN", "4821"),
        ("CALLGATE_SECRET_SHORT", "a9z"),
    ]);

    let pin = store
        .get(&name("pin"), None)
        .await
        .expect("4 characters is accepted");
    let error = store
        .get(&name("short"), None)
        .await
        .expect_err("3 characters is refused");
    let text = error.to_string();

    assert_eq!(pin.expose_secret(), "4821");
    assert!(text.contains("short") && text.contains('4'), "{text}");
    assert!(!text.contains("a9z"), "the error shows the value: {text}");
}
