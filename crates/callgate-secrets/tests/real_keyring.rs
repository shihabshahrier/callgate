//! Never merged: the backend against a real Secret Service, one phase a run.
use callgate_secrets::{ExposeSecret, KeychainStore, SecretName, SecretStore, SecretString, UserId};
use std::path::PathBuf;

fn name(text: &str) -> SecretName {
    SecretName::parse(text).expect("a valid name")
}

#[tokio::test(flavor = "current_thread")]
async fn real_keyring_phase() {
    let dir = PathBuf::from(std::env::var("KR_DIR").expect("KR_DIR"));
    let who = std::env::var("KR_WHO").expect("KR_WHO");
    let user = UserId::new("ana");
    let opened = KeychainStore::open(&dir);
    let phase = std::env::var("KR_PHASE").expect("KR_PHASE");
    if phase == "unreachable" {
        let error = opened.err().expect("no Secret Service");
        assert_eq!(error.code(), "backend_unavailable");
        println!("said: {error}");
        return;
    }
    let store = opened.expect("the Secret Service");
    assert_eq!(store.label(), "the Secret Service");
    let (own, other) = (name(&format!("by-{who}")), name("by-old"));
    match phase.as_str() {
        "write" => {
            let value = |v: &str| SecretString::from(format!("{v}-by-{who}-0123456789"));
            store.put(&own, None, value("first")).await.expect("put");
            store.put(&own, None, value("shared")).await.expect("put over");
            store.put(&own, Some(&user), value("user")).await.expect("put for a user");
        }
        "read-old" => {
            for (whose, start) in [(None, "shared"), (Some(&user), "user")] {
                let got = store.get(&other, whose).await.expect("get");
                assert_eq!(got.expose_secret(), format!("{start}-by-old-0123456789"));
            }
        }
        "replace-old" => {
            store
                .put(&other, None, SecretString::from("replaced-0123456789"))
                .await
                .expect("put over the old one");
            let got = store.get(&other, None).await.expect("one entry, not two");
            assert_eq!(got.expose_secret(), "replaced-0123456789");
        }
        "delete" => {
            for whose in [None, Some(&user)] {
                store.delete(&other, whose).await.expect("delete");
                let gone = store.get(&other, whose).await.expect_err("gone");
                assert_eq!(gone.code(), "secret_missing");
            }
        }
        other => panic!("phase {other}"),
    }
}
