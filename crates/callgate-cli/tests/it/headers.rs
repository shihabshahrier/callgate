//! CON-001 (#17): `callgate check` validates `[server.<name>] headers` the way
//! the dispatcher does, so a config that passes `check` also connects: an
//! HTTP server only, every value `secret:<name>`, names that are HTTP tokens,
//! no header callgate or the transport sets, no `Authorization` next to
//! `auth`, no name twice in any case, and no secret over `http://` to a host
//! that is not loopback. A value is never repeated: it may be a credential
//! pasted by mistake.

use crate::support::{Run, assert_invalid, assert_valid, callgate, mentions, names_position};

fn check(contents: &str) -> Run {
    let dir = tempfile::tempdir().expect("temporary directory");
    std::fs::write(dir.path().join("callgate.toml"), contents).expect("write");
    callgate(dir.path(), &["check", "callgate.toml"])
}

/// A config whose server `shop` (on line 3) has `line` (line 5) after `url`
/// (line 4).
fn server(url: &str, line: &str) -> String {
    format!("version = 1\n\n[server.shop]\nurl = \"{url}\"\n{line}\n")
}

const URL: &str = "https://shop.example.com/mcp";

/// `check` refuses `contents` with an error on line `line` that mentions every
/// word of `words`, and never repeats a `CANARY` value.
fn refused_at(contents: &str, line: u32, words: &[&str]) {
    let result = check(contents);
    assert_invalid(&result, "callgate.toml", None);
    assert!(
        names_position(&result.stderr, "callgate.toml", line),
        "no error on line {line}:\n{contents}\n{}",
        result.stderr
    );
    for word in words {
        assert!(
            mentions(&result.stderr, word),
            "does not mention {word:?}:\n{contents}\n{}",
            result.stderr
        );
    }
    assert!(
        !result.stderr.contains("CANARY") && !result.stdout.contains("CANARY"),
        "repeats a value:\n{}",
        result.stderr
    );
}

#[test]
fn con_001_check_accepts_headers_with_secret_references() {
    let result = check(&format!(
        "version = 1\n\n[server.shop]\nurl = \"{URL}\"\nheaders = {{ \"X-Api-Key\" = \"secret:shop-x-api-key\", \"X-Tenant\" = \"secret:shop-tenant\" }}\n\n[server.basic]\nurl = \"http://127.0.0.1:8080/mcp\"\nheaders = {{ Authorization = \"secret:basic-authorization\" }}\n"
    ));

    assert_valid(&result, "callgate.toml");
}

#[test]
fn con_001_check_refuses_a_literal_header_value_without_repeating_it() {
    refused_at(
        &server(
            URL,
            "headers = { \"X-Api-Key\" = \"CANARY-pasted-key-0123\" }",
        ),
        5,
        &["X-Api-Key", "secret:"],
    );
}

#[test]
fn con_001_check_applies_the_secret_name_rule_to_header_references() {
    refused_at(
        &server(URL, "headers = { \"X-Api-Key\" = \"secret:Not_A_Name\" }"),
        5,
        &["secret:Not_A_Name"],
    );
}

#[test]
fn con_001_check_refuses_header_names_that_are_not_http_tokens() {
    for name in ["", "X Api", "X-Api:", "X(Api)", "X/Api", "Ünicode"] {
        refused_at(
            &server(
                URL,
                &format!("headers = {{ \"{name}\" = \"secret:shop-x-api-key\" }}"),
            ),
            5,
            &["header"],
        );
    }
}

#[test]
fn con_001_check_refuses_headers_callgate_or_the_transport_sets() {
    for name in [
        "Host",
        "content-length",
        "CONNECTION",
        "Mcp-Session-Id",
        "mcp-protocol-version",
        "Origin",
    ] {
        refused_at(
            &server(
                URL,
                &format!("headers = {{ \"{name}\" = \"secret:shop-x-api-key\" }}"),
            ),
            5,
            &[name],
        );
    }
}

#[test]
fn con_001_check_refuses_authorization_next_to_auth() {
    let config = format!(
        "version = 1\n\n[server.shop]\nurl = \"{URL}\"\nauth = \"secret:shop-token\"\nheaders = {{ authorization = \"secret:shop-basic\" }}\n"
    );
    let result = check(&config);

    assert_invalid(&result, "callgate.toml", None);
    assert!(
        [5, 6]
            .iter()
            .any(|line| names_position(&result.stderr, "callgate.toml", *line)),
        "no error on line 5 or 6:\n{}",
        result.stderr
    );
    for word in ["auth", "authorization"] {
        assert!(mentions(&result.stderr, word), "{word}:\n{}", result.stderr);
    }
}

#[test]
fn con_001_check_refuses_a_header_named_twice_in_any_case() {
    refused_at(
        &server(
            URL,
            "headers = { \"X-Api-Key\" = \"secret:shop-x-api-key\", \"x-api-key\" = \"secret:shop-other\" }",
        ),
        5,
        &["x-api-key"],
    );
}

#[test]
fn con_001_check_refuses_headers_on_a_stdio_server() {
    let result = check(
        "version = 1\n\n[server.shop]\ncommand = \"shop-mcp\"\nheaders = { \"X-Api-Key\" = \"secret:shop-x-api-key\" }\n",
    );

    assert_invalid(&result, "callgate.toml", None);
    assert!(
        names_position(&result.stderr, "callgate.toml", 5),
        "{}",
        result.stderr
    );
    for word in ["headers", "HTTP"] {
        assert!(mentions(&result.stderr, word), "{word}:\n{}", result.stderr);
    }
}

#[test]
fn con_001_check_refuses_header_secrets_over_http_to_another_host() {
    refused_at(
        &server(
            "http://shop.example.com/mcp",
            "headers = { \"X-Api-Key\" = \"secret:shop-x-api-key\" }",
        ),
        5,
        &["https://"],
    );
    for url in [
        "http://127.0.0.1:8080/mcp",
        "http://[::1]:8080/mcp",
        "http://localhost:8080/mcp",
    ] {
        let result = check(&server(
            url,
            "headers = { \"X-Api-Key\" = \"secret:shop-x-api-key\" }",
        ));
        assert_valid(&result, "callgate.toml");
    }
}

#[test]
fn con_001_check_headers_must_be_a_table_of_strings() {
    refused_at(&server(URL, "headers = \"X-Api-Key\""), 5, &["headers"]);
    refused_at(
        &server(URL, "headers = { \"X-Api-Key\" = 7 }"),
        5,
        &["X-Api-Key"],
    );
}

/// `check` refuses what the dispatcher refuses for `auth` too (#31: a config
/// that passes `check` must connect): a bearer token over `http://` to a host
/// that is not loopback, and `auth` on a stdio server.
#[test]
fn con_001_check_refuses_auth_the_dispatcher_refuses() {
    refused_at(
        &server(
            "http://shop.example.com/mcp",
            "auth = \"secret:shop-token\"",
        ),
        5,
        &["https://"],
    );
    let result = check(&server(
        "http://127.0.0.1:8080/mcp",
        "auth = \"secret:shop-token\"",
    ));
    assert_valid(&result, "callgate.toml");

    let stdio = check(
        "version = 1\n\n[server.shop]\ncommand = \"shop-mcp\"\nauth = \"secret:shop-token\"\n",
    );
    assert_invalid(&stdio, "callgate.toml", None);
    assert!(
        names_position(&stdio.stderr, "callgate.toml", 5),
        "{}",
        stdio.stderr
    );
    assert!(mentions(&stdio.stderr, "HTTP"), "{}", stdio.stderr);
}
