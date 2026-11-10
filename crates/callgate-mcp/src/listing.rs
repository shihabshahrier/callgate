//! Caps on what one server's tool listing may hold (#162), checked page by
//! page as the pages arrive: once a page passes a cap, no further page is
//! requested, so the memory a listing takes is bounded by the caps and one
//! message (the transport's bound), not by what the server sends.

use std::io;

use rmcp::model::Tool;

/// The MCP transport's bound on one message from a server: rmcp drops a
/// stdio line longer than this, and fails an SSE event longer than this.
pub const MAX_MESSAGE_BYTES: usize = rmcp::transport::async_rw::DEFAULT_MAX_LINE_LENGTH;

const KIB: usize = 1_024;
const MIB: usize = 1_024 * KIB;

/// What one server's tool listing may hold, the `[limits]` keys
/// `listing_mb`, `listing_tools`, `tool_description_kb` and
/// `tool_schema_kb`. A value equal to a cap is within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListingLimits {
    /// Bytes of every tool of the listing together, each counted as its
    /// compact JSON once decoded (`listing_mb`, in MiB).
    pub listing_bytes: usize,
    /// Tools in the listing (`listing_tools`).
    pub tools: usize,
    /// Bytes of one tool's description and title together, as UTF-8
    /// (`tool_description_kb`, in KiB).
    pub description_bytes: usize,
    /// Bytes of one tool's `inputSchema` and `outputSchema` together, as
    /// compact JSON (`tool_schema_kb`, in KiB).
    pub schema_bytes: usize,
}

impl ListingLimits {
    /// Each `[limits]` key's default: 16 MiB, 2,000 tools, 64 KiB and
    /// 64 KiB.
    pub const DEFAULT: ListingLimits = ListingLimits {
        listing_bytes: 16 * MIB,
        tools: 2_000,
        description_bytes: 64 * KIB,
        schema_bytes: 64 * KIB,
    };

    /// The limits as the `[limits]` keys give them: `listing_mb` in MiB,
    /// `listing_tools` in tools, `tool_description_kb` and `tool_schema_kb`
    /// in KiB.
    pub fn from_keys(
        listing_mb: usize,
        listing_tools: usize,
        tool_description_kb: usize,
        tool_schema_kb: usize,
    ) -> Self {
        Self {
            listing_bytes: listing_mb.saturating_mul(MIB),
            tools: listing_tools,
            description_bytes: tool_description_kb.saturating_mul(KIB),
            schema_bytes: tool_schema_kb.saturating_mul(KIB),
        }
    }
}

impl Default for ListingLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The cap a listing went over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Over {
    /// More tools than `listing_tools`.
    Tools,
    /// More bytes of tools than `listing_mb`.
    Bytes,
    /// The tool named here has a description and title over
    /// `tool_description_kb`.
    Description(String),
    /// The tool named here has schemas over `tool_schema_kb`.
    Schema(String),
    /// A message of the listing is over [`MAX_MESSAGE_BYTES`].
    Message,
}

impl Over {
    /// The `[limits]` key of the cap, or `message` for the transport's bound.
    pub(crate) fn key(&self) -> &'static str {
        match self {
            Self::Tools => "listing_tools",
            Self::Bytes => "listing_mb",
            Self::Description(_) => "tool_description_kb",
            Self::Schema(_) => "tool_schema_kb",
            Self::Message => "message",
        }
    }

    /// What went over, for an operator; `name` shows a tool's name (the
    /// server's text, so the caller quotes it).
    pub(crate) fn describe(&self, limits: &ListingLimits, name: impl Fn(&str) -> String) -> String {
        match self {
            Self::Tools => format!(
                "its tool listing has more than {} tools, the `listing_tools` limit in [limits]",
                limits.tools
            ),
            Self::Bytes => format!(
                "its tool listing is over {} MiB, the `listing_mb` limit in [limits]",
                limits.listing_bytes / MIB
            ),
            Self::Description(tool) => format!(
                "the description and title of its tool {} are over {} KiB, the \
                 `tool_description_kb` limit in [limits]",
                name(tool),
                limits.description_bytes / KIB
            ),
            Self::Schema(tool) => format!(
                "the schemas of its tool {} are over {} KiB, the `tool_schema_kb` limit in \
                 [limits]",
                name(tool),
                limits.schema_bytes / KIB
            ),
            Self::Message => format!(
                "a message of its tool listing is over {} MiB, the MCP transport's bound on one \
                 message",
                MAX_MESSAGE_BYTES / MIB
            ),
        }
    }
}

/// A listing's tools so far, counted against its limits. What a server
/// lists is its own text, so each page is counted before the next is
/// asked for.
#[derive(Debug)]
pub struct Tally {
    limits: ListingLimits,
    tools: usize,
    bytes: usize,
}

/// A server's `tools/list` pages, counted as they arrive.
impl callgate_proto::UntrustedParser for Tally {}

impl Tally {
    /// No tools yet, against `limits`.
    pub fn new(limits: ListingLimits) -> Self {
        Self {
            limits,
            tools: 0,
            bytes: 0,
        }
    }

    /// Counts the tools of one page, in order; the first cap one of them
    /// passes is the error.
    pub fn page(&mut self, tools: &[Tool]) -> Result<(), Over> {
        for tool in tools {
            self.tool(tool)?;
        }
        Ok(())
    }

    fn tool(&mut self, tool: &Tool) -> Result<(), Over> {
        let limits = &self.limits;
        let described = tool.description.as_deref().map_or(0, str::len)
            + tool.title.as_deref().map_or(0, str::len);
        if described > limits.description_bytes {
            return Err(Over::Description(tool.name.to_string()));
        }
        let schemas = json_len(|c| serde_json::to_writer(c, &*tool.input_schema))
            + tool
                .output_schema
                .as_deref()
                .map_or(0, |schema| json_len(|c| serde_json::to_writer(c, schema)));
        if schemas > limits.schema_bytes {
            return Err(Over::Schema(tool.name.to_string()));
        }
        self.tools += 1;
        if self.tools > limits.tools {
            return Err(Over::Tools);
        }
        self.bytes = self
            .bytes
            .saturating_add(json_len(|c| serde_json::to_writer(c, tool)));
        if self.bytes > limits.listing_bytes {
            return Err(Over::Bytes);
        }
        Ok(())
    }
}

/// The length of the compact JSON `write` writes (as `serde_json::to_vec`
/// would make it), counted without keeping it.
fn json_len(write: impl FnOnce(&mut Counter) -> serde_json::Result<()>) -> usize {
    let mut counter = Counter(0);
    // Serializing a decoded tool or a JSON object cannot fail, and the
    // counter never refuses a write.
    let _ = write(&mut counter);
    counter.0
}

struct Counter(usize);

impl io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn tool(value: Value) -> Tool {
        serde_json::from_value(value).expect("a tool")
    }

    /// #162: each measure is the one the tests and the ruling on #168 fix,
    /// and a value equal to a cap is within it.
    #[test]
    fn con_003_each_measure_counts_what_the_ruling_says() {
        let described = tool(json!({"name": "t", "description": "dé", "title": "T",
                                    "inputSchema": {"type": "object"}}));
        // "dé" is 3 bytes of UTF-8, and "T" one.
        let limits = ListingLimits {
            description_bytes: 4,
            ..ListingLimits::DEFAULT
        };
        assert_eq!(
            Tally::new(limits).page(std::slice::from_ref(&described)),
            Ok(())
        );
        let limits = ListingLimits {
            description_bytes: 3,
            ..ListingLimits::DEFAULT
        };
        assert_eq!(
            Tally::new(limits).page(std::slice::from_ref(&described)),
            Err(Over::Description("t".into()))
        );
        // `{"type":"object"}` is 17 bytes; with an output schema, 34.
        let schemas = tool(json!({"name": "s", "inputSchema": {"type": "object"},
                                  "outputSchema": {"type": "object"}}));
        for (cap, over) in [(34, false), (33, true)] {
            let limits = ListingLimits {
                schema_bytes: cap,
                ..ListingLimits::DEFAULT
            };
            let tallied = Tally::new(limits).page(std::slice::from_ref(&schemas));
            assert_eq!(tallied.is_err(), over, "{cap}: {tallied:?}");
        }
        // The listing's bytes: each tool's compact JSON as decoded.
        let size = serde_json::to_vec(&described).expect("JSON").len();
        assert_eq!(json_len(|c| serde_json::to_writer(c, &described)), size);
        for (cap, over) in [(2 * size, false), (2 * size - 1, true)] {
            let limits = ListingLimits {
                listing_bytes: cap,
                ..ListingLimits::DEFAULT
            };
            let mut tally = Tally::new(limits);
            let tallied = tally
                .page(std::slice::from_ref(&described))
                .and_then(|()| tally.page(std::slice::from_ref(&described)));
            assert_eq!(tallied == Err(Over::Bytes), over, "{cap}: {tallied:?}");
        }
        // The tools, across pages.
        let limits = ListingLimits {
            tools: 2,
            ..ListingLimits::DEFAULT
        };
        let mut tally = Tally::new(limits);
        assert_eq!(tally.page(&[described.clone(), described.clone()]), Ok(()));
        assert_eq!(tally.page(&[described]), Err(Over::Tools));
    }

    #[test]
    fn con_003_the_keys_are_powers_of_two() {
        assert_eq!(
            ListingLimits::from_keys(16, 2_000, 64, 64),
            ListingLimits::DEFAULT
        );
        assert_eq!(
            ListingLimits::from_keys(1, 1, 1, 1).listing_bytes,
            1_048_576
        );
        assert_eq!(
            ListingLimits::from_keys(1, 1, 1, 1).description_bytes,
            1_024
        );
        assert_eq!(MAX_MESSAGE_BYTES, 16 * 1_048_576);
    }
}
