//! CRD-003: known secret values, and their common encodings, are replaced
//! with `[REDACTED:<secret name>]` (data.md, "Redaction"; details proposed
//! on #34) before results, worker output, logs and journal entries reach the
//! model or disk.

use callgate_secrets::{Redactor, SecretName, SecretString};
use rstest::rstest;
use serde_json::json;

const SECRET: &str = "ghp-CANARY-redact-0123";
const MARK: &str = "[REDACTED:github-readonly]";

fn redactor(secrets: &[(&str, &str)]) -> Redactor {
    Redactor::new(secrets.iter().map(|(name, value)| {
        (
            SecretName::parse(name).expect("a valid name"),
            SecretString::from((*value).to_owned()),
        )
    }))
}

fn github() -> Redactor {
    redactor(&[("github-readonly", SECRET)])
}

#[test]
fn crd_003_a_value_is_replaced_with_its_name() {
    let text = format!("token={SECRET} and again {SECRET}.");

    assert_eq!(
        github().redact(&text),
        format!("token={MARK} and again {MARK}.")
    );
}

#[test]
fn crd_003_text_without_secrets_is_unchanged() {
    let text = "nothing to see here: ghp- CANARY redact";

    assert_eq!(github().redact(text), text);
}

#[rstest]
#[case::standard("Z2hwLUNBTkFSWS1yZWRhY3QtMDEyMw==")]
#[case::unpadded("Z2hwLUNBTkFSWS1yZWRhY3QtMDEyMw")]
fn crd_003_base64_of_a_value_is_replaced(#[case] encoded: &str) {
    let text = format!("header: Basic {encoded} end");

    let out = github().redact(&text);

    assert!(!out.contains("Z2hwLUNBTkFSWS1yZWRhY3Qt"), "{out}");
    assert!(out.contains(MARK), "{out}");
    assert!(
        out.starts_with("header: Basic ") && out.ends_with(" end"),
        "{out}"
    );
}

#[test]
fn crd_003_url_safe_base64_of_a_value_is_replaced() {
    // This value's base64 has `+` and `/`, which the URL-safe alphabet
    // writes as `-` and `_`.
    let redactor = redactor(&[("odd-token", "~~~>>>???CANARY")]);

    for encoded in ["fn5+Pj4+Pz8/Q0FOQVJZ", "fn5-Pj4-Pz8_Q0FOQVJZ"] {
        let out = redactor.redact(&format!("x {encoded} y"));
        assert!(!out.contains("Pj4"), "{encoded}: {out}");
        assert!(out.contains("[REDACTED:odd-token]"), "{encoded}: {out}");
    }
}

#[rstest]
#[case::after_five_bytes("dXNlcjpnaHAtQ0FOQVJZLXJlZGFjdC0wMTIz", "aHAtQ0FOQVJZLXJlZGFjdC0wMTIz")]
#[case::after_one_byte("eGdocC1DQU5BUlktcmVkYWN0LTAxMjM=", "cC1DQU5BUlktcmVkYWN0LTAx")]
#[case::after_two_bytes("eHlnaHAtQ0FOQVJZLXJlZGFjdC0wMTIz", "aHAtQ0FOQVJZLXJlZGFjdC0wMTIz")]
fn crd_003_a_value_inside_a_longer_base64_string_is_replaced(
    #[case] encoded: &str,
    #[case] determined_by_the_secret: &str,
) {
    // base64("user:" + secret), as in an `Authorization: Basic` header: the
    // secret starts mid-group, so its characters differ from base64(secret).
    let out = github().redact(&format!("Authorization: Basic {encoded}"));

    assert!(!out.contains(determined_by_the_secret), "{out}");
    assert!(out.contains(MARK), "{out}");
}

#[rstest]
#[case::upper_hex("p%40ss%20w%2Frd%26CANARY%3D1")]
#[case::lower_hex("p%40ss%20w%2frd%26CANARY%3d1")]
#[case::plus_for_space("p%40ss+w%2Frd%26CANARY%3D1")]
fn crd_003_percent_encoded_values_are_replaced(#[case] encoded: &str) {
    let redactor = redactor(&[("shop-password", "p@ss w/rd&CANARY=1")]);

    let out = redactor.redact(&format!("https://shop.example/login?pw={encoded}&next=/"));

    assert_eq!(
        out,
        "https://shop.example/login?pw=[REDACTED:shop-password]&next=/"
    );
}

#[test]
fn crd_003_json_escaped_values_in_raw_text_are_replaced() {
    let redactor = redactor(&[("odd", "a\"b\\c-CANARY")]);
    let raw = r#"{"note": "a\"b\\c-CANARY"}"#;

    let out = redactor.redact(raw);

    assert!(!out.contains("CANARY"), "{out}");
    assert!(out.contains("[REDACTED:odd]"), "{out}");
}

#[test]
fn crd_003_json_values_and_keys_are_redacted_recursively() {
    let value = json!({
        "token": SECRET,
        "nested": [{"note": format!("use {SECRET} here")}, 7, null],
        SECRET: "a secret as a key"
    });

    let out = github().redact_json(&value);

    assert!(!out.to_string().contains("CANARY"), "{out}");
    assert_eq!(out["token"], json!(MARK));
    assert_eq!(out["nested"][0]["note"], json!(format!("use {MARK} here")));
    assert_eq!(out["nested"][1], json!(7));
    assert_eq!(out[MARK], json!("a secret as a key"));
}

#[test]
fn crd_003_the_longest_match_wins_when_secrets_overlap() {
    let redactor = redactor(&[("short", "CANARY-1"), ("long", "CANARY-1234")]);

    assert_eq!(
        redactor.redact("a CANARY-1234 b CANARY-1 c"),
        "a [REDACTED:long] b [REDACTED:short] c"
    );
}

#[test]
fn crd_003_short_secrets_are_redacted_too() {
    // A four-digit PIN is exactly the low-entropy value that must not leak.
    let redactor = redactor(&[("pin", "4821")]);

    assert_eq!(
        redactor.redact("your pin is 4821"),
        "your pin is [REDACTED:pin]"
    );
}

#[test]
fn crd_003_a_redactor_without_secrets_changes_nothing() {
    let redactor = redactor(&[]);

    assert_eq!(redactor.redact("anything at all"), "anything at all");
}

#[test]
fn crd_003_a_secret_split_across_chunks_is_never_emitted() {
    let text = format!("start {SECRET} middle {SECRET} end");
    let whole = github().redact(&text);

    // Every way of cutting the text into two chunks, and into one-byte chunks.
    for cut in 0..=text.len() {
        if !text.is_char_boundary(cut) {
            continue;
        }
        let mut stream = github().stream();
        let mut out = stream.push(&text[..cut]);
        out.push_str(&stream.push(&text[cut..]));
        out.push_str(&stream.finish());
        assert_eq!(out, whole, "cut at {cut}");
    }
    let mut stream = github().stream();
    let mut out = String::new();
    for ch in text.chars() {
        let piece = stream.push(&ch.to_string());
        assert!(
            !piece.contains("CANA"),
            "a piece of the secret was emitted: {piece:?}"
        );
        out.push_str(&piece);
    }
    out.push_str(&stream.finish());
    assert_eq!(out, whole);
}

#[test]
fn crd_003_the_stream_holds_back_no_more_than_it_must() {
    let mut stream = github().stream();

    let out = stream.push(&"x".repeat(1000));

    assert!(
        out.len() >= 1000 - SECRET.len() * 4,
        "held back {} of 1000 bytes",
        1000 - out.len()
    );
}
