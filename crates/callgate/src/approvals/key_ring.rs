#[cfg(test)]
mod tests {
    //! APP-003's key-ring parse tests, moved here from callgate-gate's
    //! `approvals.rs` and `approval_tokens.rs` with the parse (the
    //! architect's ruling on #260). Their cases and assertions are unchanged.

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::parse_key_ring;

    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    /// The secret's value is parsed strictly. Errors name the line, never the
    /// value.
    #[test]
    fn app_003_a_bad_key_ring_names_the_line_never_the_value() {
        let short = STANDARD.encode([9u8; 31]);
        let nine = vec![key(1); 9].join("\n");
        let bad_date = format!("{}\n{} yesterday", key(1), key(2));
        let extra = format!("{} 2099-01-01T00:00:00Z extra", key(1));
        let cases: [(&str, Option<usize>); 6] = [
            ("", None),
            ("not-base64!!", Some(1)),
            (short.as_str(), Some(1)),
            (bad_date.as_str(), Some(2)),
            (extra.as_str(), Some(1)),
            (nine.as_str(), None),
        ];
        for (value, line) in cases {
            let error = parse_key_ring(value)
                .err()
                .unwrap_or_else(|| panic!("{value:?} is refused"));
            if let Some(line) = line {
                assert_eq!(error.line, line, "{value:?}: {error}");
            }
            let text = error.to_string();
            for part in value.split_whitespace() {
                assert!(!text.contains(part), "the error quotes the value: {text}");
            }
        }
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
            assert!(parse_key_ring(&format!("{key} {good}")).is_ok(), "{good}");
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
            let error = parse_key_ring(&format!("{key} {bad}"))
                .err()
                .unwrap_or_else(|| panic!("{bad} is refused"));
            assert_eq!(error.line, 1, "{bad}");
            assert!(!error.message.contains(&key), "{bad}: {error}");
        }
    }
}
