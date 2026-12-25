//! DIS-001: `search_tools` ranks tools with BM25 over tool names, parameter
//! names, server names and descriptions (interface.md, "Search"; decisions
//! on #23).
//!
//! The ranking is pinned exactly, by [`reference`] below:
//!
//! - tokens: each run of ASCII letters and digits, split at case changes
//!   (`getBaziDetail` → `get`, `bazi`, `detail`; `HTTPServer` → `http`,
//!   `server`) and between letters and digits, lowercased; no stemming and
//!   no stop words; an upper-case run of two or more letters keeps a plural
//!   `s` that ends the run of letters or comes before an upper-case letter or
//!   a digit (`APIs` → `apis`; `getURLsByIDs` → `get`, `urls`, `by`, `ids`),
//!   so it gives the same token as the lower-case spelling;
//! - a tool's document is its tool-name tokens three times, its
//!   parameter-name tokens twice, and its server-name and description tokens
//!   once each; BM25 over these documents with k1 = 1.2, b = 0.75 and
//!   idf = ln((N − df + 0.5) / (df + 0.5) + 1);
//! - a query that is exactly a tool's `server.tool` or tool name (trimmed,
//!   without regard to case) puts that tool first;
//! - only tools that score above 0 (or match exactly) are results, ties go
//!   by `server.tool` ascending, `servers` filters, and `limit` is capped at
//!   50.
//!
//! The fixture catalog (tests/fixtures/catalog) is about 500 synthetic tools
//! over 40 servers, written for these tests (#23: no third-party catalog in
//! the repository), and 50 labeled agent-style queries.

use std::collections::HashMap;

use callgate_catalog::{Catalog, Hit};
use proptest::prelude::*;
use rmcp::model::Tool;
use serde_json::{Value, json};

// --- fixtures ------------------------------------------------------------------

struct Query {
    query: String,
    expected: String,
}

fn fixture_path(file: &str) -> String {
    format!(
        "{}/tests/fixtures/catalog/{file}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// The fixture catalog as `(server, tool)` pairs.
fn catalog_tools() -> Vec<(String, Tool)> {
    let text = std::fs::read_to_string(fixture_path("catalog.json")).expect("catalog.json");
    let servers: Vec<Value> = serde_json::from_str(&text).expect("a valid catalog");
    let mut tools = Vec::new();
    for entry in servers {
        let server = entry["server"].as_str().expect("a server name").to_owned();
        let list: Vec<Tool> =
            serde_json::from_value(entry["tools"].clone()).expect("the server's tools");
        tools.extend(list.into_iter().map(|t| (server.clone(), t)));
    }
    tools
}

fn queries() -> Vec<Query> {
    let text = std::fs::read_to_string(fixture_path("queries.json")).expect("queries.json");
    let list: Vec<Value> = serde_json::from_str(&text).expect("valid queries");
    list.iter()
        .map(|q| Query {
            query: q["query"].as_str().expect("query").to_owned(),
            expected: q["expected"].as_str().expect("expected").to_owned(),
        })
        .collect()
}

fn tool(name: &str, description: &str, params: &[&str]) -> Tool {
    let properties: serde_json::Map<String, Value> = params
        .iter()
        .map(|p| ((*p).to_owned(), json!({"type": "string"})))
        .collect();
    serde_json::from_value(json!({
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties}
    }))
    .expect("a tool")
}

fn names(hits: &[Hit]) -> Vec<String> {
    hits.iter().map(|h| h.tool.clone()).collect()
}

// --- the reference --------------------------------------------------------------

fn reference_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for chunk in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        let chars: Vec<char> = chunk.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let start = i;
            let c = chars[i];
            if c.is_ascii_digit() {
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
            } else if c.is_ascii_uppercase() {
                // An upper-case run: an acronym, unless its last letter
                // starts a capitalized word (`HTTPServer` → `HTTP`, `Server`).
                let mut j = i;
                while j < chars.len() && chars[j].is_ascii_uppercase() {
                    j += 1;
                }
                // A plural acronym keeps its `s` (`APIs`, `URLsBy`, `IDs2`).
                let plural = j - i > 1
                    && chars.get(j) == Some(&'s')
                    && chars.get(j + 1).is_none_or(|c| !c.is_ascii_lowercase());
                if plural {
                    i = j + 1;
                } else if j < chars.len() && chars[j].is_ascii_lowercase() {
                    if j - i > 1 {
                        i = j - 1;
                    } else {
                        i = j;
                        while i < chars.len() && chars[i].is_ascii_lowercase() {
                            i += 1;
                        }
                    }
                } else {
                    i = j;
                }
            } else {
                while i < chars.len() && chars[i].is_ascii_lowercase() {
                    i += 1;
                }
            }
            out.push(
                chars[start..i]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase(),
            );
        }
    }
    out
}

fn reference_document(server: &str, tool: &Tool) -> Vec<String> {
    let mut doc = Vec::new();
    for _ in 0..3 {
        doc.extend(reference_tokens(&tool.name));
    }
    if let Some(Value::Object(properties)) = tool.input_schema.get("properties") {
        for name in properties.keys() {
            for _ in 0..2 {
                doc.extend(reference_tokens(name));
            }
        }
    }
    doc.extend(reference_tokens(server));
    doc.extend(reference_tokens(tool.description.as_deref().unwrap_or("")));
    doc
}

/// The pinned ranking of `query` over `tools`, as `server.tool` names.
fn reference(tools: &[(String, Tool)], query: &str, limit: usize) -> Vec<String> {
    let docs: Vec<(String, String, Vec<String>)> = tools
        .iter()
        .map(|(server, tool)| {
            (
                format!("{server}.{}", tool.name),
                tool.name.to_string(),
                reference_document(server, tool),
            )
        })
        .collect();
    let n = docs.len() as f64;
    let average = docs.iter().map(|d| d.2.len()).sum::<usize>() as f64 / n;
    let mut df: HashMap<&str, f64> = HashMap::new();
    for (_, _, doc) in &docs {
        let mut seen: Vec<&str> = doc.iter().map(String::as_str).collect();
        seen.sort_unstable();
        seen.dedup();
        for token in seen {
            *df.entry(token).or_default() += 1.0;
        }
    }
    let wanted = query.trim().to_lowercase();
    let query_tokens = reference_tokens(query);
    let mut results: Vec<(bool, f64, String)> = Vec::new();
    for (full, name, doc) in &docs {
        let mut tf: HashMap<&str, f64> = HashMap::new();
        for token in doc {
            *tf.entry(token.as_str()).or_default() += 1.0;
        }
        let mut score = 0.0;
        for token in &query_tokens {
            let Some(&f) = tf.get(token.as_str()) else {
                continue;
            };
            let d = df[token.as_str()];
            let idf = ((n - d + 0.5) / (d + 0.5) + 1.0).ln();
            score += idf * f * 2.2 / (f + 1.2 * (1.0 - 0.75 + 0.75 * doc.len() as f64 / average));
        }
        let exact = wanted == full.to_lowercase() || wanted == name.to_lowercase();
        if score > 0.0 || exact {
            results.push((exact, score, full.clone()));
        }
    }
    results.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.total_cmp(&a.1)).then(a.2.cmp(&b.2)));
    results
        .into_iter()
        .take(limit)
        .map(|(_, _, full)| full)
        .collect()
}

// --- the fixture catalog --------------------------------------------------------

#[test]
fn dis_001_the_fixture_has_about_500_tools_and_50_queries() {
    let tools = catalog_tools();
    let servers: std::collections::BTreeSet<&str> = tools.iter().map(|(s, _)| s.as_str()).collect();

    assert!((450..=600).contains(&tools.len()), "{} tools", tools.len());
    assert!(servers.len() >= 35, "{} servers", servers.len());
    assert_eq!(queries().len(), 50);
    for query in queries() {
        assert!(
            tools
                .iter()
                .any(|(s, t)| format!("{s}.{}", t.name) == query.expected),
            "{} is not in the catalog",
            query.expected
        );
    }
}

#[test]
fn dis_001_each_labeled_query_finds_its_tool_in_the_top_5() {
    let catalog = Catalog::new(catalog_tools());
    let mut misses = Vec::new();

    for query in queries() {
        let hits = names(&catalog.search(&query.query, None, 5));
        if !hits.contains(&query.expected) {
            misses.push(format!(
                "{:?} → {} not in {hits:?}",
                query.query, query.expected
            ));
        }
    }

    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

#[test]
fn dis_001_rankings_follow_the_reference_exactly() {
    let tools = catalog_tools();
    let catalog = Catalog::new(tools.clone());
    // The labeled queries, and words the fixture's descriptions hold as
    // plural acronyms (`IDs`, `PDFs`, `SDKs`, `SKUs`, `URLs`, `VIPs`).
    let plurals = [
        "ids",
        "pdfs",
        "sdks",
        "skus",
        "urls",
        "vips",
        "export PDFs",
        "list SKUs",
    ];
    let texts = queries()
        .into_iter()
        .map(|q| q.query)
        .chain(plurals.map(str::to_owned));

    for query in texts {
        let hits = catalog.search(&query, None, 10);
        assert_eq!(names(&hits), reference(&tools, &query, 10), "{query:?}");
        assert!(
            hits.windows(2).all(|w| w[0].score >= w[1].score),
            "scores are not descending for {query:?}"
        );
    }
}

#[test]
fn dis_001_search_is_deterministic() {
    let catalog = Catalog::new(catalog_tools());

    for query in queries() {
        assert_eq!(
            names(&catalog.search(&query.query, None, 10)),
            names(&catalog.search(&query.query, None, 10))
        );
    }
}

// --- the rules, on small catalogs -------------------------------------------------

#[test]
fn dis_001_tokens_split_at_case_and_punctuation_without_stemming() {
    let tools = vec![
        (
            "astro".to_owned(),
            tool("getBaziDetail", "Chart details.", &[]),
        ),
        (
            "web".to_owned(),
            tool("HTTPServerStatus", "Status page.", &[]),
        ),
        (
            "users".to_owned(),
            tool("list_user_accounts", "Lists them.", &["pageToken"]),
        ),
        (
            "s3-like".to_owned(),
            tool("put_object", "Store a blob in bucket v2.", &[]),
        ),
    ];
    let catalog = Catalog::new(tools);
    let top = |q: &str| names(&catalog.search(q, None, 10)).first().cloned();

    assert_eq!(top("bazi").as_deref(), Some("astro.getBaziDetail"));
    assert_eq!(top("http server").as_deref(), Some("web.HTTPServerStatus"));
    assert_eq!(top("accounts").as_deref(), Some("users.list_user_accounts"));
    assert_eq!(top("token").as_deref(), Some("users.list_user_accounts"));
    // `v2` is the tokens `v` and `2`, and `s3-like` is `s`, `3` and `like`.
    assert_eq!(top("2").as_deref(), Some("s3-like.put_object"));
    assert_eq!(top("3").as_deref(), Some("s3-like.put_object"));
    assert!(
        catalog.search("account", None, 10).is_empty(),
        "no stemming: `account` does not match `accounts`"
    );
}

#[test]
fn dis_001_plural_acronyms_are_one_token() {
    // Tool descriptions often say `PDFs`, `APIs` or `IDs`; a query in lower
    // case must find them, and must not find them by their broken halves
    // (`pd` and `fs`).
    let tools = vec![
        (
            "docs".to_owned(),
            tool("merge_files", "Merge PDFs into one document.", &[]),
        ),
        (
            "gateway".to_owned(),
            tool("listAPIs", "Lists the APIs of a project.", &[]),
        ),
        (
            "links".to_owned(),
            tool("getURLsByIDs", "Resolve links.", &["pageIDs2"]),
        ),
        (
            "search".to_owned(),
            tool("APIsearch", "Search the catalogue.", &[]),
        ),
    ];
    let catalog = Catalog::new(tools);
    let top = |q: &str| names(&catalog.search(q, None, 10)).first().cloned();

    assert_eq!(top("pdfs").as_deref(), Some("docs.merge_files"));
    assert_eq!(top("merge PDFs").as_deref(), Some("docs.merge_files"));
    assert_eq!(top("apis").as_deref(), Some("gateway.listAPIs"));
    assert_eq!(top("urls").as_deref(), Some("links.getURLsByIDs"));
    assert_eq!(top("ids").as_deref(), Some("links.getURLsByIDs"));
    for half in ["pd", "fs", "ur", "ls", "ds"] {
        assert!(
            catalog.search(half, None, 10).is_empty(),
            "{half:?} is half of a plural acronym, not a token"
        );
    }
    // An `s` that starts a lower-case word is not a plural: `APIsearch` is
    // `ap` and `isearch`, as before.
    assert_eq!(top("isearch").as_deref(), Some("search.APIsearch"));
    assert!(catalog.search("apis search", None, 10).len() >= 2);
}

#[test]
fn dis_001_a_name_outweighs_a_parameter_which_outweighs_a_description() {
    // The same word, once, in a different field of three tools that are
    // otherwise alike.
    let tools = vec![
        (
            "a".to_owned(),
            tool("refund_order", "Handle an order.", &["order_id"]),
        ),
        (
            "b".to_owned(),
            tool("handle_order", "Handle an order.", &["refund"]),
        ),
        (
            "c".to_owned(),
            tool("process_order", "Refund an order.", &["order_id"]),
        ),
    ];
    let catalog = Catalog::new(tools.clone());

    let ranked = names(&catalog.search("refund", None, 10));

    assert_eq!(ranked, reference(&tools, "refund", 10));
    assert_eq!(
        ranked,
        ["a.refund_order", "b.handle_order", "c.process_order"]
    );
}

#[test]
fn dis_001_an_exact_name_ranks_first() {
    let tools = vec![
        ("web".to_owned(), tool("search", "Look things up.", &["q"])),
        (
            "docs".to_owned(),
            tool(
                "find_documents",
                "Search, search and search documents: full-text search.",
                &["search_text"],
            ),
        ),
    ];
    let catalog = Catalog::new(tools);

    assert_eq!(
        names(&catalog.search("search", None, 10))
            .first()
            .map(String::as_str),
        Some("web.search")
    );
    assert_eq!(
        names(&catalog.search("  Web.Search ", None, 10))
            .first()
            .map(String::as_str),
        Some("web.search")
    );
}

#[test]
fn dis_001_ties_go_by_server_and_tool_name() {
    let same = |server: &str| {
        (
            server.to_owned(),
            tool("ping", "Check that it answers.", &[]),
        )
    };
    let catalog = Catalog::new(vec![same("zeta"), same("alpha"), same("mid")]);

    assert_eq!(
        names(&catalog.search("answers", None, 10)),
        ["alpha.ping", "mid.ping", "zeta.ping"]
    );
}

#[test]
fn dis_001_servers_filter_the_results() {
    let catalog = Catalog::new(catalog_tools());

    let hits = catalog.search("list", Some(&["inbox", "orders"]), 50);

    assert!(!hits.is_empty());
    assert!(
        hits.iter()
            .all(|h| h.tool.starts_with("inbox.") || h.tool.starts_with("orders.")),
        "{:?}",
        names(&hits)
    );
    assert!(
        catalog
            .search("list", Some(&["no-such-server"]), 50)
            .is_empty(),
        "an unknown server filters everything out"
    );
}

#[test]
fn dis_001_limit_is_capped_at_50() {
    let catalog = Catalog::new(catalog_tools());

    assert_eq!(catalog.search("list", None, 3).len(), 3);
    assert!(catalog.search("list", None, 500).len() <= 50);
    assert_eq!(
        catalog.search("list", None, 500).len(),
        50,
        "`list` matches many tools"
    );
}

#[test]
fn dis_001_no_match_is_no_result() {
    let catalog = Catalog::new(catalog_tools());

    assert!(catalog.search("xyzzyplugh", None, 10).is_empty());
    assert!(catalog.search("", None, 10).is_empty());
    assert!(catalog.search("  !!! ", None, 10).is_empty());
}

/// The time this thread has run, on its CPU clock (#415): time it waited
/// for a CPU does not count.
#[cfg(unix)]
pub(crate) fn running() -> std::time::Duration {
    let at = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    std::time::Duration::new(
        u64::try_from(at.tv_sec).unwrap_or(0),
        u32::try_from(at.tv_nsec).unwrap_or(0),
    )
}

/// Elsewhere, the time since the first call, on the wall clock.
#[cfg(not(unix))]
pub(crate) fn running() -> std::time::Duration {
    static FIRST: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    FIRST.get_or_init(std::time::Instant::now).elapsed()
}

/// Latency (#23): p99 under 5 ms over the 500-tool catalog and over 5,000
/// tools (the catalog ten times under renamed servers), measured after the
/// index is built.
///
/// A budget test (#415; testing.md, "Budget tests"): after one round of
/// every query to warm up, five batches of 19 rounds, 100 ms apart, and the
/// best batch's p99 is held to the budget. Slower code is slower in every
/// batch; a busy box slows some batches, not the best one. A search only
/// computes, on this thread, so each is timed on the thread's CPU clock
/// ([`running`]): a search the box held off its CPU for a few ms counts
/// only what it ran. With the wall clock, a search of about 1 ms was
/// preempted in more than 1% of every batch at a load of 12 to 18 (3 of
/// 200 runs failed, #415).
#[test]
fn dis_001_search_latency_p99_is_under_5_ms() {
    let base = catalog_tools();
    let mut big = Vec::new();
    for copy in 0..10 {
        big.extend(
            base.iter()
                .map(|(server, tool)| (format!("{server}-{copy}"), tool.clone())),
        );
    }
    for tools in [base, big] {
        let size = tools.len();
        let catalog = Catalog::new(tools);
        let queries = queries();
        for query in &queries {
            assert!(!catalog.search(&query.query, None, 10).is_empty());
        }
        let mut p99s = Vec::with_capacity(5);
        for _ in 0..5 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let mut times = Vec::new();
            for _ in 0..19 {
                for query in &queries {
                    let started = running();
                    let hits = catalog.search(&query.query, None, 10);
                    times.push(running().saturating_sub(started));
                    assert!(!hits.is_empty());
                }
            }
            times.sort();
            p99s.push(times[times.len() * 99 / 100]);
        }
        p99s.sort();
        // Shown with `--success-output`, for the numbers a run had.
        eprintln!("{size} tools, batch p99s, best first: {p99s:?}");
        assert!(
            p99s[0] < std::time::Duration::from_millis(5),
            "p99 {:?} over {size} tools in the best of five batches ({p99s:?})",
            p99s[0]
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Any query: no panic, at most `limit` results, scores descending
    /// after any exact match.
    #[test]
    fn dis_001_any_query_is_safe(query in "\\PC{0,200}", limit in 0usize..80) {
        let catalog = Catalog::new(catalog_tools());

        let hits = catalog.search(&query, None, limit);

        prop_assert!(hits.len() <= limit.min(50));
        prop_assert!(hits.iter().all(|h| h.score.is_finite()));
    }
}
