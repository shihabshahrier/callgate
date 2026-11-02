//! CON-001 (#17): `[server.<name>] headers` on an HTTP server. Every value is
//! a `secret:<name>` reference, resolved from the secret store when the
//! connection opens (like `auth`, #16) and sent on every request; values
//! never appear in the config, in `Debug`, or in errors. Header names are
//! HTTP tokens compared without regard to case; the ones callgate or the
//! transport sets itself are refused, and so is `Authorization` next to
//! `auth`.

use std::sync::Arc;

use callgate_mcp::{Dispatcher, ServerConfig};
use callgate_secrets::{EnvStore, SecretStore};

use crate::support::{github_mock, within};

const KEY: &str = "key-CANARY-0123";
const TENANT: &str = "tenant-CANARY-4567";

fn store() -> Arc<dyn SecretStore> {
    Arc::new(EnvStore::from_vars([
        ("CALLGATE_SECRET_SHOP_X_API_KEY".to_owned(), KEY.to_owned()),
        ("CALLGATE_SECRET_SHOP_TENANT".to_owned(), TENANT.to_owned()),
    ]))
}

#[tokio::test]
async fn con_001_headers_are_resolved_and_sent_on_every_request() {
    let server = github_mock(false);
    let http = server.serve_http().await.expect("serve");
    let config = ServerConfig::http("shop", http.url())
        .header("X-Api-Key", "secret:shop-x-api-key")
        .header("X-Tenant", "secret:shop-tenant");
    assert!(!format!("{config:?}").contains("CANARY"), "{config:?}");
    let dispatcher = Dispatcher::new(vec![config])
        .expect("valid")
        .with_secrets(store());

    within(dispatcher.list_tools("shop")).await.expect("listed");
    within(dispatcher.list_tools("shop"))
        .await
        .expect("listed again");

    let requests = server.recorder().requests();
    assert!(requests.len() >= 2, "{requests:#?}");
    for request in &requests {
        assert_eq!(
            request.headers.get("x-api-key").map(String::as_str),
            Some(KEY),
            "{} without the key: {:?}",
            request.method,
            request.headers
        );
        assert_eq!(
            request.headers.get("x-tenant").map(String::as_str),
            Some(TENANT),
            "{} without the tenant: {:?}",
            request.method,
            request.headers
        );
    }
    assert!(!format!("{dispatcher:?}").contains("CANARY"));
}

#[tokio::test]
async fn con_001_a_missing_header_secret_fails_the_connection_naming_it() {
    let server = github_mock(false);
    let http = server.serve_http().await.expect("serve");
    let dispatcher = Dispatcher::new(vec![
        ServerConfig::http("shop", http.url()).header("X-Api-Key", "secret:shop-missing-key"),
    ])
    .expect("valid")
    .with_secrets(store());

    let error = within(dispatcher.list_tools("shop"))
        .await
        .expect_err("missing");
    let text = error.to_string();

    assert_eq!(error.code(), "secret_missing");
    assert_eq!(error.server(), Some("shop"));
    assert!(text.contains("shop-missing-key"), "{text}");
    assert!(!text.contains("CANARY"), "{text}");
    assert!(
        server.recorder().requests().is_empty(),
        "a request was sent without its header"
    );
}

/// `Dispatcher::new` refuses `config`; the message, which must mention
/// `needle`, never repeats a header value.
fn refused(config: ServerConfig, needle: &str) {
    let error = Dispatcher::new(vec![config]).expect_err(needle);
    let text = error.to_string();
    assert_eq!(error.code(), "invalid_config", "{needle}: {text}");
    assert!(
        text.to_lowercase().contains(&needle.to_lowercase()),
        "{needle}: {text}"
    );
    assert!(
        !text.contains("CANARY"),
        "{needle}: repeats a value: {text}"
    );
}

const URL: &str = "https://shop.example.com/mcp";

#[test]
fn con_001_header_values_must_be_secret_references() {
    refused(
        ServerConfig::http("shop", URL).header("X-Api-Key", "CANARY-literal-key"),
        "secret:<name>",
    );
    refused(
        ServerConfig::http("shop", URL).header("X-Api-Key", "secret:Not_A_Name"),
        "secret:Not_A_Name",
    );
}

#[test]
fn con_001_header_names_must_be_http_tokens() {
    for name in [
        "", "X Api", "X-Api:", "X-Api\t", "Ünicode", "X(Api)", "X/Api",
    ] {
        refused(
            ServerConfig::http("shop", URL).header(name, "secret:shop-x-api-key"),
            "header",
        );
    }
}

#[test]
fn con_001_headers_callgate_or_the_transport_sets_are_refused() {
    for name in [
        "Host",
        "content-length",
        "CONNECTION",
        "Mcp-Session-Id",
        "mcp-protocol-version",
        "Origin",
    ] {
        refused(
            ServerConfig::http("shop", URL).header(name, "secret:shop-x-api-key"),
            name,
        );
    }
}

#[test]
fn con_001_authorization_is_refused_next_to_auth_and_allowed_alone() {
    refused(
        ServerConfig::http("shop", URL)
            .auth("secret:shop-token")
            .header("authorization", "secret:shop-basic"),
        "authorization",
    );
    Dispatcher::new(vec![
        ServerConfig::http("shop", URL).header("Authorization", "secret:shop-basic"),
    ])
    .expect("an Authorization header without `auth` is valid");
}

#[test]
fn con_001_a_header_named_twice_in_any_case_is_refused() {
    refused(
        ServerConfig::http("shop", URL)
            .header("X-Api-Key", "secret:shop-x-api-key")
            .header("x-api-key", "secret:shop-other-key"),
        "x-api-key",
    );
}

#[test]
fn con_001_headers_on_a_stdio_server_are_refused() {
    refused(
        ServerConfig::stdio("shop", "/bin/true").header("X-Api-Key", "secret:shop-x-api-key"),
        "headers",
    );
}

#[test]
fn con_001_header_secrets_need_https_or_a_loopback_host() {
    refused(
        ServerConfig::http("shop", "http://shop.example.com/mcp")
            .header("X-Api-Key", "secret:shop-x-api-key"),
        "https://",
    );
    for url in [
        "http://127.0.0.1:8080/mcp",
        "http://[::1]:8080/mcp",
        "http://localhost:8080/mcp",
        "https://shop.example.com/mcp",
    ] {
        Dispatcher::new(vec![
            ServerConfig::http("shop", url).header("X-Api-Key", "secret:shop-x-api-key"),
        ])
        .unwrap_or_else(|error| panic!("{url}: {error}"));
    }
}
