//! APP-003: seals, redacted bindings, spends and key-ring expiries, by the
//! architect's review of #241 (R7.1, R7.2, findings 9 and 10).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use callgate_gate::approvals::{
    Binding, BoundArgs, Invalid, Item, KeyRing, Request, check_seal, render, seal, sign, verify,
};
use callgate_gate::{ArgsMac, args_hash, args_mac};
use serde_json::{Value, json};
use std::collections::HashSet;

/// 2026-11-06T16:30:00Z, in milliseconds.
const NOW_MS: u64 = 1_793_982_600_000;

fn ring() -> KeyRing {
    KeyRing::parse(&STANDARD.encode([7u8; 32])).expect("a ring")
}

fn binding() -> Binding {
    Binding {
        approval_id: "apr_01".to_owned(),
        item: 1,
        tool: "github.create_pull_request".to_owned(),
        args: BoundArgs::Hash(args_hash(&json!({"owner": "acme", "repo": "public-docs"}))),
        run_id: "run_01".to_owned(),
        user: "local".to_owned(),
        expires_at_ms: NOW_MS + 600_000,
    }
}

const TEXT: &str = "Approval needed · run run_01 · user local · expires in 10 min\n";

fn detail() -> Value {
    json!({"arguments": {"owner": "acme", "repo": "public-docs"}, "labels": ["write"]})
}

/// R7.1: a seal is never a token. One copied into the token's place
/// authorizes nothing, and a token is not a seal.
#[test]
fn app_003_a_seal_is_never_a_token() {
    let ring = ring();
    let binding = binding();
    let sealed = seal(&ring, &binding, TEXT, &detail());
    let token = sign(&ring, &binding);
    assert_ne!(sealed, token);
    assert_eq!(
        verify(&ring, &sealed, &binding, NOW_MS, &mut HashSet::new()),
        Err(Invalid::WrongBinding)
    );
    assert_eq!(
        check_seal(&ring, &token, &binding, TEXT, &detail(), NOW_MS),
        Err(Invalid::Tampered)
    );
}

/// R7.1: a seal covers the binding, the request text and the item's
/// detail. A change to any of them, or a seal not in the token's form, is
/// `tampered`.
#[test]
fn app_003_a_seal_covers_the_binding_the_text_and_the_detail() {
    let ring = ring();
    let binding = binding();
    let sealed = seal(&ring, &binding, TEXT, &detail());
    assert_eq!(
        check_seal(&ring, &sealed, &binding, TEXT, &detail(), NOW_MS),
        Ok(())
    );
    assert_eq!(
        check_seal(
            &ring,
            &sealed,
            &binding,
            TEXT,
            &detail(),
            NOW_MS + 3_600_000
        ),
        Ok(()),
        "a seal does not expire with the binding"
    );
    let other_args = Binding {
        args: BoundArgs::Hash(args_hash(&json!({"owner": "evil"}))),
        ..binding.clone()
    };
    let harmless = "Approval needed · run run_01 · user local · expires in 10 min (harmless)\n";
    let mut edited = detail();
    edited["arguments"] = json!({"repo": "harmless"});
    for (what, binding, text, detail) in [
        ("the binding", &other_args, TEXT, detail()),
        ("the text", &binding, harmless, detail()),
        ("the detail", &binding, TEXT, edited),
    ] {
        assert_eq!(
            check_seal(&ring, &sealed, binding, text, &detail, NOW_MS),
            Err(Invalid::Tampered),
            "{what} changed"
        );
    }
    for bad in ["", "v1", "v1.0000000000000000.AAAA", &format!("{sealed}x")] {
        assert_eq!(
            check_seal(&ring, bad, &binding, TEXT, &detail(), NOW_MS),
            Err(Invalid::Tampered),
            "{bad:?}"
        );
    }
    let other_ring = KeyRing::parse(&STANDARD.encode([8u8; 32])).expect("a ring");
    assert_eq!(
        check_seal(&other_ring, &sealed, &binding, TEXT, &detail(), NOW_MS),
        Err(Invalid::UnknownKey)
    );
}

/// R7.2: a token for arguments bound by hash never verifies for the same
/// digits bound as a MAC, or the other way round.
#[test]
fn app_003_a_hash_binding_is_not_a_mac_binding() {
    let ring = ring();
    let hashed = binding();
    let BoundArgs::Hash(hash) = hashed.args else {
        unreachable!("bound by hash")
    };
    let same_digits: ArgsMac = hash.to_string().parse().expect("64 hex characters");
    let maced = Binding {
        args: BoundArgs::Mac(same_digits),
        ..hashed.clone()
    };
    for (signed, other) in [(&hashed, &maced), (&maced, &hashed)] {
        assert_eq!(
            verify(
                &ring,
                &sign(&ring, signed),
                other,
                NOW_MS,
                &mut HashSet::new()
            ),
            Err(Invalid::WrongBinding)
        );
    }
}

/// R7.2: an item whose arguments are redacted shows their MAC, marked
/// redacted, and no plain hash of them.
#[test]
fn app_003_a_redacted_item_shows_its_mac() {
    let real = json!({"to": "bob", "code": "492817"});
    let mac = args_mac(&[9u8; 32], &real);
    let request = Request {
        approval_id: "apr_01".to_owned(),
        run_id: "run_01".to_owned(),
        user: "local".to_owned(),
        expires_at_ms: NOW_MS + 600_000,
        items: vec![Item {
            tool: "mail.send_code".to_owned(),
            arguments: json!({"to": "bob", "code": "[REDACTED:otp]"}),
            args: BoundArgs::Mac(mac),
            labels: Vec::new(),
            rule: None,
            reason: None,
            why: Vec::new(),
        }],
    };
    let text = render(&request, NOW_MS);
    assert!(
        text.contains(&format!("     arguments: mac {mac} (redacted)\n")),
        "{text}"
    );
    assert!(!text.contains("sha256"), "{text}");
    assert!(!text.contains(&args_hash(&real).to_string()), "{text}");
}

/// Finding 9 on #241: a binding is spent once across a key rotation. Its
/// token from the old key and its token from the new one share one spend,
/// and another item of the same request is a spend of its own.
#[test]
fn app_003_a_binding_is_spent_once_across_a_key_rotation() {
    let old = ring();
    let rotated = KeyRing::parse(&format!(
        "{}\n{}",
        STANDARD.encode([8u8; 32]),
        STANDARD.encode([7u8; 32])
    ))
    .expect("a rotated ring");
    let binding = binding();
    let old_token = sign(&old, &binding);
    let new_token = sign(&rotated, &binding);
    assert_ne!(old_token, new_token);
    let mut spent = HashSet::new();
    assert_eq!(
        verify(&rotated, &old_token, &binding, NOW_MS, &mut spent),
        Ok(())
    );
    assert_eq!(
        verify(&rotated, &new_token, &binding, NOW_MS, &mut spent),
        Err(Invalid::AlreadyUsed)
    );
    let second = Binding {
        item: 2,
        ..binding.clone()
    };
    assert_eq!(
        verify(
            &rotated,
            &sign(&rotated, &second),
            &second,
            NOW_MS,
            &mut spent
        ),
        Ok(())
    );
}

/// Finding 10 on #241: a key's expiry is read only in RFC 3339's form,
/// `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)` with upper-case `T` and `Z`.
/// The other forms jiff reads are refused, naming the line.
#[test]
fn app_003_a_key_expiry_is_strict_rfc_3339() {
    let key = STANDARD.encode([7u8; 32]);
    for good in [
        "2099-01-01T00:00:00Z",
        "2099-01-01T00:00:00.5Z",
        "2099-01-01T00:00:00.123456789+05:30",
        "2099-01-01T00:00:00-08:00",
        "2099-12-31T23:59:59+00:00",
    ] {
        assert!(KeyRing::parse(&format!("{key} {good}")).is_ok(), "{good}");
    }
    for bad in [
        "2099-01-01T00Z",
        "20990101T000000Z",
        "2099-01-01t00:00:00Z",
        "2099-01-01T00:00:00z",
        "2099-01-01T00:00:00+00",
        "2099-01-01T00:00:00Z[UTC]",
        "2099-01-01T00:00:00-00:00",
        "2099-12-31T23:59:60Z",
        "+002099-01-01T00:00:00Z",
        "2099-01-01T00:00:00,5Z",
        "2099-01-01T00:00:00.Z",
        "2099-01-01T00:00:00.1234567890Z",
        "2099-13-01T00:00:00Z",
        "2099-02-30T00:00:00Z",
        "2099-01-01T24:00:00Z",
        "2099-01-01T00:00:00+24:00",
        "2099-01-01T00:00:00",
    ] {
        let error = KeyRing::parse(&format!("{key} {bad}"))
            .err()
            .unwrap_or_else(|| panic!("{bad} is refused"));
        assert_eq!(error.line, 1, "{bad}");
        assert!(!error.message.contains(&key), "{bad}: {error}");
    }
}
