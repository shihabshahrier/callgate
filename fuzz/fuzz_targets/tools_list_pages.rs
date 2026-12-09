//! fuzzes: callgate_mcp::Tally
//!
//! TRU-003 (#232), CON-003 (#162): a server's `tools/list` pages, which it
//! controls, are counted against the listing caps page by page as they
//! arrive. Any pages count without a panic, and the caps hold: while every
//! page passes, each tool's description and schemas, the number of tools
//! and their total bytes are within their caps, each counted as documented
//! (`callgate_mcp::ListingLimits`).
//!
//! Each page is read as `serve` reads one (C7 of the review of #275):
//! typed by rmcp as a server's result, or, when its `ttlMs` or `cacheScope`
//! is not one rmcp types, by callgate's own fallback (`callgate_mcp::
//! page_of`). A hint never panics, and a `ttlMs` read as milliseconds was
//! a whole number written as one: of either sign, past `i64` and `u64`
//! included (C4 of the review of #275 reads one below zero as 0 and one
//! past the cap as the cap), never a fraction, an exponent or a string.
#![no_main]

use callgate_mcp::{ListingLimits, Tally, TtlHint, page_of};
use libfuzzer_sys::fuzz_target;
use rmcp::model::ServerResult;

fuzz_target!(|data: &[u8]| {
    // Four bytes of small caps, then the pages, separated by NUL.
    let [listing, tools, description, schema, rest @ ..] = data else {
        return;
    };
    let limits = ListingLimits {
        listing_bytes: usize::from(*listing) * 64,
        tools: usize::from(*tools),
        description_bytes: usize::from(*description),
        schema_bytes: usize::from(*schema) * 8,
    };
    let mut tally = Tally::new(limits);
    let (mut count, mut bytes) = (0usize, 0usize);
    for page in rest.split(|b| *b == 0) {
        let raw: Option<serde_json::Value> = serde_json::from_slice(page).ok();
        let Ok(result) = serde_json::from_slice::<ServerResult>(page) else {
            continue;
        };
        let Some(read) = page_of(result) else {
            continue;
        };
        if let (TtlHint::Ms(_), Some(raw)) = (read.ttl, &raw) {
            let ttl = &raw["ttlMs"];
            // With `arbitrary_precision` a number keeps the text it was
            // written as, so a whole number past `i64` or `u64` is
            // neither `is_i64` nor `is_u64`, and C4 still reads it.
            let whole = ttl.as_number().is_some_and(|number| {
                let text = number.to_string();
                let digits = text.strip_prefix('-').unwrap_or(&text);
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            });
            assert!(
                whole,
                "a ttlMs that is no whole number was read as milliseconds: {ttl}"
            );
        }
        let page = read.page;
        let passed = tally.page(&page.tools).is_ok();
        if !passed {
            // A page past a cap ends the listing: no further page is read.
            return;
        }
        for tool in &page.tools {
            let described = tool.description.as_deref().map_or(0, str::len)
                + tool.title.as_deref().map_or(0, str::len);
            assert!(
                described <= limits.description_bytes,
                "{described} bytes of description"
            );
            let schemas = serde_json::to_vec(&*tool.input_schema).expect("json").len()
                + tool
                    .output_schema
                    .as_deref()
                    .map_or(0, |s| serde_json::to_vec(s).expect("json").len());
            assert!(schemas <= limits.schema_bytes, "{schemas} bytes of schemas");
            count += 1;
            bytes += serde_json::to_vec(tool).expect("json").len();
        }
        assert!(count <= limits.tools, "{count} tools passed");
        assert!(bytes <= limits.listing_bytes, "{bytes} bytes passed");
    }
});
