//! A JSON number's value as plain decimal digits, for redacting an all-digit
//! secret wherever a number holds it, in any notation (#290; the reviews of
//! #293).

/// A JSON number literal's value as plain decimal digits: the sign, the
/// point and the exponent gone, the exponent applied.
///
/// `4.111111111111111e15`, `411111111111111.1e1` and `41111111111111110e-1`
/// all give digits that hold `4111111111111111`, and `4.11e6` gives
/// `4110000`. The zeros the exponent adds on either side are kept to at most
/// the `zeros` given to [`parse`](Self::parse): a run of zeros longer than
/// every pattern matched against it adds no match, so a pattern is in the
/// digits exactly when it is in the full expansion, and `1e999999999` stays
/// short.
///
/// The text comes from a server, a model or a script (a number in a result,
/// or a string that holds one), so it is parsed strictly and in linear time
/// (TRU-003).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainNumber {
    /// The digits before the point, with no leading zero.
    integer: String,
    /// The digits after the point, as the expansion has them.
    fraction: String,
}

impl callgate_proto::UntrustedParser for PlainNumber {}

impl PlainNumber {
    /// `text` when it is exactly one JSON number literal (RFC 8259, section
    /// 6: `-`, then `0` or a digit run with no leading zero, then an
    /// optional fraction and exponent), with the zeros the exponent adds
    /// kept to at most `zeros` on each side; `None` for anything else,
    /// whitespace included.
    pub fn parse(text: &str, zeros: usize) -> Option<PlainNumber> {
        let bytes = text.as_bytes();
        let digits_from = |mut at: usize| {
            while bytes.get(at).is_some_and(u8::is_ascii_digit) {
                at += 1;
            }
            at
        };
        let mut at = usize::from(bytes.first() == Some(&b'-'));
        let whole_start = at;
        at = match bytes.get(at) {
            Some(b'0') => at + 1,
            Some(b'1'..=b'9') => digits_from(at),
            _ => return None,
        };
        let whole = &text[whole_start..at];
        let mut fraction = "";
        if bytes.get(at) == Some(&b'.') {
            let start = at + 1;
            at = digits_from(start);
            if at == start {
                return None;
            }
            fraction = &text[start..at];
        }
        let mut exponent: i64 = 0;
        if matches!(bytes.get(at), Some(b'e' | b'E')) {
            at += 1;
            let negative = match bytes.get(at) {
                Some(b'-') => {
                    at += 1;
                    true
                }
                Some(b'+') => {
                    at += 1;
                    false
                }
                _ => false,
            };
            let start = at;
            at = digits_from(start);
            if at == start {
                return None;
            }
            // An exponent too large for an i64 is as good as infinite: the
            // zeros it adds are capped anyway.
            let magnitude = text[start..at].parse::<i64>().unwrap_or(i64::MAX);
            exponent = if negative { -magnitude } else { magnitude };
        }
        if at != bytes.len() {
            return None;
        }
        Some(Self::expand(whole, fraction, exponent, zeros))
    }

    fn expand(whole: &str, fraction: &str, exponent: i64, zeros: usize) -> PlainNumber {
        let count = whole.len() + fraction.len();
        // Where the point falls among the digits once the exponent moves it.
        let point = i64::try_from(whole.len())
            .unwrap_or(i64::MAX)
            .saturating_add(exponent);
        let all = || whole.chars().chain(fraction.chars());
        let (integer, fraction): (String, String) = if point <= 0 {
            let leading = usize::try_from(point.unsigned_abs())
                .unwrap_or(usize::MAX)
                .min(zeros);
            (
                String::new(),
                std::iter::repeat_n('0', leading).chain(all()).collect(),
            )
        } else {
            let point = usize::try_from(point).unwrap_or(usize::MAX);
            if point >= count {
                let trailing = (point - count).min(zeros);
                (
                    all().chain(std::iter::repeat_n('0', trailing)).collect(),
                    String::new(),
                )
            } else {
                (all().take(point).collect(), all().skip(point).collect())
            }
        };
        PlainNumber {
            integer: integer.trim_start_matches('0').to_owned(),
            fraction,
        }
    }

    /// The plain digits: the integer part with no leading zero, then the
    /// fraction. A pattern that starts with a non-zero digit is in them
    /// exactly when it is in the full expansion.
    pub fn digits(&self) -> String {
        format!("{}{}", self.integer, self.fraction)
    }

    /// Whether the value is the whole number written with `significant`
    /// digits (no leading zero; empty for zero).
    pub fn equals(&self, significant: &str) -> bool {
        self.fraction.bytes().all(|b| b == b'0') && self.integer == significant
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digits(text: &str, zeros: usize) -> String {
        PlainNumber::parse(text, zeros)
            .unwrap_or_else(|| panic!("{text} is a number"))
            .digits()
    }

    /// #290: a number's plain digits, in every notation JSON allows, with
    /// the zeros an exponent adds kept to `zeros`.
    #[test]
    fn crd_003_plain_digits_apply_the_exponent() {
        for (text, expected) in [
            ("4111111111111111", "4111111111111111"),
            ("-4.111111111111111e15", "4111111111111111"),
            ("4.111111111111111E+15", "4111111111111111"),
            ("411111111111111.1e1", "4111111111111111"),
            ("0.4111111111111111e16", "4111111111111111"),
            ("41111111111111110e-1", "41111111111111110"),
            ("4.11e6", "4110000"),
            ("1e-7", "000001"),
            ("0.1", "1"),
            ("-0", ""),
            ("1.5e300", "1500000"),
            ("1e99999999999999999999999", "100000"),
            ("1e-99999999999999999999", "000001"),
        ] {
            assert_eq!(digits(text, 5), expected, "{text}");
        }
    }

    /// B2 of the architect's review of #293: a value equals a short secret's
    /// significant digits only when it is that whole number.
    #[test]
    fn crd_003_a_value_equals_a_whole_number_in_any_notation() {
        for text in ["42", "42.0", "4.2e1", "420e-1", "0.42e2", "-42", "42.000e0"] {
            assert!(
                PlainNumber::parse(text, 4).expect(text).equals("42"),
                "{text}"
            );
        }
        for text in ["4.2", "420", "142", "42.5", "0.042e2", "4.2e2", "1e999"] {
            assert!(
                !PlainNumber::parse(text, 4).expect(text).equals("42"),
                "{text}"
            );
        }
        for text in ["0", "-0", "0.0", "0e5", "0e-99999999999999999999"] {
            assert!(
                PlainNumber::parse(text, 4).expect(text).equals(""),
                "{text}"
            );
        }
    }

    /// Only one whole JSON number literal parses.
    #[test]
    fn crd_003_only_a_json_number_literal_parses() {
        for text in [
            "",
            "-",
            "+1",
            "01",
            "1.",
            ".5",
            "1e",
            "1e+",
            "--1",
            " 1",
            "1 ",
            "0x10",
            "1_000",
            "NaN",
            "Infinity",
            "1.2.3",
            "١٢",
            "4111111111111111a",
        ] {
            assert_eq!(PlainNumber::parse(text, 4), None, "{text:?}");
        }
    }
}
