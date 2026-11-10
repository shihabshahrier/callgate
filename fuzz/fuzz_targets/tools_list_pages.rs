//! fuzzes: callgate_mcp::Tally
//!
//! TRU-003 (#232), CON-003 (#162): a server's `tools/list` pages, which it
//! controls, are counted against the listing caps page by page as they
//! arrive. Any pages count without a panic, and the caps hold: while every
//! page passes, each tool's description and schemas, the number of tools
//! and their total bytes are within their caps, each counted as documented
//! (`callgate_mcp::ListingLimits`).
//!
//! Needs `callgate_mcp::Tally` (today `pub(crate)` in `listing.rs`) and its
//! error to be public.
#![no_main]

use callgate_mcp::{ListingLimits, Tally};
use libfuzzer_sys::fuzz_target;
use rmcp::model::ListToolsResult;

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
        let Ok(page) = serde_json::from_slice::<ListToolsResult>(page) else {
            continue;
        };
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
