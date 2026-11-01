//! CRD-001: secret names match `^[a-z0-9][a-z0-9_.-]{0,63}$`.

use callgate_secrets::SecretName;
use rstest::rstest;

#[rstest]
#[case::simple("github-readonly")]
#[case::one_letter("a")]
#[case::one_digit("0")]
#[case::dots("callgate.journal-mac")]
#[case::underscore("bikroy_buddy")]
#[case::digits_first("2fa-backup")]
#[case::longest(&"a".repeat(64))]
fn crd_001_valid_names(#[case] name: &str) {
    let parsed = SecretName::parse(name).expect("a valid name");

    assert_eq!(parsed.as_str(), name);
    assert_eq!(parsed.to_string(), name);
}

#[rstest]
#[case::empty("")]
#[case::upper_case("GitHub")]
#[case::starts_with_dash("-github")]
#[case::starts_with_dot(".github")]
#[case::starts_with_underscore("_github")]
#[case::space("git hub")]
#[case::slash("team/github")]
#[case::colon("secret:github")]
#[case::non_ascii("gítub")]
#[case::newline("github\n")]
#[case::too_long(&"a".repeat(65))]
fn crd_001_invalid_names_are_refused(#[case] name: &str) {
    let error = SecretName::parse(name).expect_err("an invalid name");

    assert_eq!(error.code(), "invalid_name");
    assert!(
        error.to_string().contains("a-z0-9"),
        "the error states the rule: {error}"
    );
}
