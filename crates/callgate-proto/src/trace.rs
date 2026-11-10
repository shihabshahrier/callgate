//! W3C trace context (JRN-006; ruling OQ2 on #223). A client may send its
//! span as `_meta.traceparent`, which becomes the parent of the run's span,
//! and each downstream call carries its own call span the same way. The
//! header is parsed strictly: version `00` only, exactly four fields,
//! lowercase hex, and neither id all zeros. Anything else is ignored, and
//! the run starts a new trace. `tracestate` is never read.

/// A trace id and a span id, as W3C's `traceparent` carries them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanContext {
    /// The trace id: 16 bytes, not all zero.
    pub trace_id: [u8; 16],
    /// The span id: 8 bytes, not all zero.
    pub span_id: [u8; 8],
}

// A client writes `_meta.traceparent` (TRU-003): fuzzed by `traceparent`.
impl crate::UntrustedParser for SpanContext {}

impl SpanContext {
    /// `00-<trace id>-<span id>-01`: version 00, sampled.
    pub fn traceparent(&self) -> String {
        format!("00-{}-{}-01", hex(&self.trace_id), hex(&self.span_id))
    }
}

/// The lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `text`'s bytes when it is exactly `N` bytes of lowercase hex, two
/// characters each.
fn hex_bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let bytes = text.as_bytes();
    let mut out = [0u8; N];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = digit(bytes[2 * index])? << 4 | digit(bytes[2 * index + 1])?;
    }
    Some(out)
}

/// The span context `value` names, if it is a valid version-00
/// `traceparent` (module docs).
pub fn parse_traceparent(value: &str) -> Option<SpanContext> {
    let mut fields = value.split('-');
    let (version, trace, span, flags) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    if fields.next().is_some() || version != "00" {
        return None;
    }
    let trace_id = hex_bytes::<16>(trace)?;
    let span_id = hex_bytes::<8>(span)?;
    hex_bytes::<1>(flags)?;
    if trace_id == [0; 16] || span_id == [0; 8] {
        return None;
    }
    Some(SpanContext { trace_id, span_id })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const SPAN: &str = "00f067aa0ba902b7";

    #[test]
    fn jrn_006_a_valid_traceparent_parses_and_writes_back() {
        let text = format!("00-{TRACE}-{SPAN}-01");
        let parsed = parse_traceparent(&text).expect("valid");
        assert_eq!(hex(&parsed.trace_id), TRACE);
        assert_eq!(hex(&parsed.span_id), SPAN);
        assert_eq!(parsed.traceparent(), text);
        assert!(parse_traceparent(&format!("00-{TRACE}-{SPAN}-00")).is_some());
    }

    #[test]
    fn jrn_006_anything_but_w3c_version_00_is_ignored() {
        for text in [
            format!("00-{}-{SPAN}-01", "0".repeat(32)),
            format!("00-{TRACE}-{}-01", "0".repeat(16)),
            format!("00-{}-{}-01", TRACE.to_uppercase(), SPAN),
            format!("ff-{TRACE}-{SPAN}-01"),
            format!("01-{TRACE}-{SPAN}-01"),
            format!("00-{}-{SPAN}-01", &TRACE[..31]),
            format!("00-{TRACE}-{SPAN}-01-00"),
            format!("00-{TRACE}-{SPAN}-0g"),
            format!("00_{TRACE}_{SPAN}_01"),
            format!(" 00-{TRACE}-{SPAN}-01"),
            format!("00-{TRACE}-{SPAN}-1"),
            String::new(),
            "00-é-x-y".to_owned(),
        ] {
            assert_eq!(parse_traceparent(&text), None, "{text:?}");
        }
    }
}
