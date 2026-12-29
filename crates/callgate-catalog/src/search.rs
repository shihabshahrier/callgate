//! Tool search (DIS-001; interface.md, "Search"; the ranking is pinned on
//! #23): BM25 over each tool's name, parameter names, server name and
//! description.
//!
//! - Tokens are the runs of ASCII letters and digits, split at case changes
//!   (`getBaziDetail` → `get`, `bazi`, `detail`; `HTTPServer` → `http`,
//!   `server`) and between letters and digits, lowercased. An acronym keeps
//!   a plural `s` that ends its letters or comes before an upper-case
//!   letter or a digit (`APIs` → `apis`, `getURLsByIDs` → `get`, `urls`,
//!   `by`, `ids`), but not one that starts a word (`APIsearch` → `ap`,
//!   `isearch`). No stemming and no stop words.
//! - A tool's document is its tool-name tokens three times, its
//!   parameter-name tokens twice, and its server-name and description
//!   tokens once each.
//! - BM25 with k1 = 1.2, b = 0.75 and idf = ln((N − df + 0.5) / (df + 0.5)
//!   + 1).
//! - A query that is exactly a tool's `server.tool` or tool name (trimmed,
//!   without regard to case) puts that tool first.
//! - Results are the tools that score above 0 (or match exactly), best
//!   first, ties by `server.tool`; at most [`MAX_RESULTS`].
//!
//! The index is built once: a search touches only the postings of the
//! query's tokens.

use std::collections::HashMap;

use rmcp::model::Tool;
use serde_json::Value;

use crate::stubs::{
    Note, ObservedType, function_names, name_is_free, python_signature_named,
    python_tool_stub_named, taken_by_imports,
};

/// Most results one search returns, whatever limit is asked for.
pub const MAX_RESULTS: usize = 50;

/// The longest query `search_tools` takes, in characters. [`Catalog::search`]
/// itself takes any: whoever hands it a query refuses a longer one first.
pub const MAX_QUERY_CHARS: usize = 500;

/// BM25's term-frequency saturation.
const K1: f64 = 1.2;
/// BM25's length normalization.
const B: f64 = 0.75;

/// How often each field's tokens count in a tool's document.
const NAME_WEIGHT: usize = 3;
const PARAMETER_WEIGHT: usize = 2;

/// How much `search_tools` and [`Catalog::describe`] say about each tool
/// (DIS-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    /// `server.tool`, one per line.
    Name,
    /// One line of Python per tool: its stub's signature and a comment with
    /// `server.tool` and the first sentence of its description.
    Signature,
    /// Each tool's whole stub, as [`Catalog::get_tool`] gives it.
    Full,
}

impl Detail {
    /// `name`, `signature` or `full`, as the meta-tool's `detail` argument.
    pub fn parse(text: &str) -> Option<Detail> {
        match text {
            "name" => Some(Detail::Name),
            "signature" => Some(Detail::Signature),
            "full" => Some(Detail::Full),
            _ => None,
        }
    }
}

/// One search result.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    /// The tool, as `server.tool`.
    pub tool: String,
    /// Its BM25 score (an exact match may score 0).
    pub score: f64,
}

/// One indexed tool.
#[derive(Debug, Clone)]
struct Entry {
    server: String,
    tool: Tool,
    /// What its stub says besides its description; not indexed.
    note: Option<Note>,
    /// Its function's name in its server's one naming (#404): what its
    /// stub and `signature` line call it.
    function: String,
    /// `server.tool`.
    full: String,
    /// The document's length, in tokens.
    length: f64,
}

/// The tools of every server, indexed for [`Catalog::search`].
#[derive(Debug, Clone)]
pub struct Catalog {
    entries: Vec<Entry>,
    /// Per token: each document that has it, and how often.
    postings: HashMap<String, Vec<(usize, f64)>>,
    /// The average document length.
    average: f64,
    /// Lowercased `server.tool` and tool names, to their documents.
    exact: HashMap<String, Vec<usize>>,
    /// The hash of the `callgate.lock` that pins the tools, for stub
    /// headers (CON-004).
    lock: Option<String>,
}

impl Catalog {
    /// Indexes `tools`, each with the name of its server.
    pub fn new(tools: Vec<(String, Tool)>) -> Catalog {
        Catalog::noted(
            tools
                .into_iter()
                .map(|(server, tool)| (server, tool, None))
                .collect(),
        )
    }

    /// Indexes `tools`, each with the name of its server and the [`Note`]
    /// its stubs and `signature` line give. A note is not indexed, so it
    /// changes no ranking. Each server's tools are named among themselves,
    /// in the order given, as [`crate::python_stub`] names them in a module.
    pub fn noted(tools: Vec<(String, Tool, Option<Note>)>) -> Catalog {
        let mut by_server: HashMap<&str, Vec<usize>> = HashMap::new();
        for (index, (server, _, _)) in tools.iter().enumerate() {
            by_server.entry(server.as_str()).or_default().push(index);
        }
        let mut functions = vec![String::new(); tools.len()];
        for indexes in by_server.values() {
            let names = function_names(indexes.iter().map(|&index| tools[index].1.name.as_ref()));
            for (&index, name) in indexes.iter().zip(names) {
                functions[index] = name;
            }
        }
        Catalog::named(
            tools
                .into_iter()
                .zip(functions)
                .map(|((server, tool, note), function)| (server, tool, note, function))
                .collect(),
        )
    }

    /// [`Catalog::noted`], each tool with its function's name: its name in
    /// its server's one naming (#404), as a run's module names it. The
    /// names are written into stubs as they are, so each is checked: a tool
    /// whose name is not an identifier, or is an import's or one its server
    /// gave a tool before, is left out, never named some other way (item 5
    /// of the review of #416).
    pub fn named(tools: Vec<(String, Tool, Option<Note>, String)>) -> Catalog {
        let mut taken: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
        let tools: Vec<(String, Tool, Option<Note>, String)> = tools
            .into_iter()
            .filter(|(server, _, _, function)| {
                let names = taken.entry(server.clone()).or_insert_with(taken_by_imports);
                name_is_free(names, function)
            })
            .collect();
        let mut entries = Vec::with_capacity(tools.len());
        let mut postings: HashMap<String, Vec<(usize, f64)>> = HashMap::new();
        let mut exact: HashMap<String, Vec<usize>> = HashMap::new();
        let mut total = 0usize;
        for (index, (server, tool, note, function)) in tools.into_iter().enumerate() {
            let document = document(&server, &tool);
            total += document.len();
            let mut counts: HashMap<&str, f64> = HashMap::new();
            for token in &document {
                *counts.entry(token.as_str()).or_default() += 1.0;
            }
            for (token, count) in counts {
                postings
                    .entry(token.to_owned())
                    .or_default()
                    .push((index, count));
            }
            let full = format!("{server}.{}", tool.name);
            for name in [full.to_lowercase(), tool.name.to_lowercase()] {
                let documents = exact.entry(name).or_default();
                if !documents.contains(&index) {
                    documents.push(index);
                }
            }
            entries.push(Entry {
                server,
                tool,
                note,
                function,
                full,
                length: document.len() as f64,
            });
        }
        let average = if entries.is_empty() {
            0.0
        } else {
            total as f64 / entries.len() as f64
        };
        Catalog {
            entries,
            postings,
            average,
            exact,
            lock: None,
        }
    }

    /// The tools `query` finds, best first: from the servers in `servers`
    /// only, when given, and at most `limit` of them (capped at
    /// [`MAX_RESULTS`]).
    pub fn search(&self, query: &str, servers: Option<&[&str]>, limit: usize) -> Vec<Hit> {
        let limit = limit.min(MAX_RESULTS);
        if limit == 0 || self.entries.is_empty() {
            return Vec::new();
        }
        let n = self.entries.len() as f64;
        // Each query token adds to the documents that have it, in the
        // query's order, so every score is the same sum the definition gives.
        let mut scores: HashMap<usize, f64> = HashMap::new();
        for token in tokens(query) {
            let Some(postings) = self.postings.get(&token) else {
                continue;
            };
            let df = postings.len() as f64;
            let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
            for &(index, f) in postings {
                let length = self.entries[index].length;
                let contribution =
                    idf * f * (K1 + 1.0) / (f + K1 * (1.0 - B + B * length / self.average));
                *scores.entry(index).or_insert(0.0) += contribution;
            }
        }
        let wanted = query.trim().to_lowercase();
        let exact: &[usize] = self.exact.get(&wanted).map_or(&[], Vec::as_slice);

        let allowed = |index: usize| {
            servers.is_none_or(|servers| servers.contains(&self.entries[index].server.as_str()))
        };
        let mut results: Vec<(bool, f64, usize)> = scores
            .iter()
            .filter(|(index, score)| **score > 0.0 && !exact.contains(index))
            .map(|(&index, &score)| (false, score, index))
            .chain(
                exact
                    .iter()
                    .map(|&index| (true, scores.get(&index).copied().unwrap_or(0.0), index)),
            )
            .filter(|(_, _, index)| allowed(*index))
            .collect();
        results.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then(b.1.total_cmp(&a.1))
                .then_with(|| self.entries[a.2].full.cmp(&self.entries[b.2].full))
        });
        results
            .into_iter()
            .take(limit)
            .map(|(_, score, index)| Hit {
                tool: self.entries[index].full.clone(),
                score,
            })
            .collect()
    }

    /// The indexed tool `server.tool`, when there is one. The name splits
    /// at its first dot: server names have none, tool names may.
    pub fn tool(&self, full: &str) -> Option<(&str, &Tool)> {
        self.entry(full)
            .map(|entry| (entry.server.as_str(), &entry.tool))
    }

    /// `tools` (as `server.tool`), in the order given, at `detail`. Names
    /// that are no tool are left out.
    pub fn describe(&self, tools: &[&str], detail: Detail) -> String {
        self.describe_observed(tools, detail, &|_| None)
    }

    /// [`describe`](Self::describe), each tool's return type as `observed`
    /// gives it by `server.tool` for a tool without an `outputSchema`
    /// (TYP-004). Observed types change with every result, so they are
    /// given here rather than built into the catalog.
    pub fn describe_observed(
        &self,
        tools: &[&str],
        detail: Detail,
        observed: &dyn Fn(&str) -> Option<ObservedType>,
    ) -> String {
        let found = tools.iter().filter_map(|full| self.entry(full));
        match detail {
            Detail::Name => found.map(|entry| format!("{}\n", entry.full)).collect(),
            // Every entry's name was checked when it was indexed, so none
            // is refused here; one that were would be left out.
            Detail::Signature => found
                .filter_map(|entry| {
                    let note = entry.note_with(observed(&entry.full));
                    python_signature_named(
                        &entry.server,
                        &entry.tool,
                        &entry.function,
                        note.as_ref(),
                    )
                    .ok()
                    .map(|line| format!("{line}\n"))
                })
                .collect(),
            Detail::Full => found
                .filter_map(|entry| {
                    let note = entry.note_with(observed(&entry.full));
                    python_tool_stub_named(
                        &entry.server,
                        &entry.tool,
                        &entry.function,
                        note.as_ref(),
                        self.lock.as_deref(),
                    )
                    .ok()
                    .map(|stub| stub.text)
                })
                .collect::<Vec<_>>()
                .join("\n\n"),
        }
    }

    /// The stub of the tool `server.tool` (DIS-003): its TYP-001 stub, or
    /// `None` when there is no such tool.
    pub fn get_tool(&self, full: &str) -> Option<String> {
        self.entry(full)
            .and_then(|entry| entry.stub(self.lock.as_deref()))
    }

    /// The indexed tool `server.tool` with its function's name in its
    /// server's one naming (#404), from the one entry, so the two never
    /// come from different listings.
    pub fn named_tool(&self, full: &str) -> Option<(&str, &Tool, &str)> {
        self.entry(full)
            .map(|entry| (entry.server.as_str(), &entry.tool, entry.function.as_str()))
    }

    /// The catalog, its stubs' headers carrying `lock`, the hash of the
    /// `callgate.lock` that pins its tools (CON-004).
    pub fn lock_hash(mut self, lock: Option<String>) -> Catalog {
        self.lock = lock;
        self
    }

    /// The entry of the tool `server.tool`; see [`Catalog::tool`].
    fn entry(&self, full: &str) -> Option<&Entry> {
        let (server, tool) = full.split_once('.')?;
        self.entries
            .iter()
            .find(|entry| entry.server == server && entry.tool.name == tool)
    }
}

impl Entry {
    /// The tool's stub, with its note (EXP-004), its header carrying `lock`
    /// (CON-004).
    /// `None` only for a name refused, which [`Catalog::named`] does not
    /// index.
    fn stub(&self, lock: Option<&str>) -> Option<String> {
        python_tool_stub_named(
            &self.server,
            &self.tool,
            &self.function,
            self.note.as_ref(),
            lock,
        )
        .ok()
        .map(|stub| stub.text)
    }

    /// Its note, with `observed` as its observed return type (TYP-004).
    fn note_with(&self, observed: Option<ObservedType>) -> Option<Note> {
        match observed {
            None => self.note.clone(),
            Some(observed) => Some(Note {
                observed: Some(observed),
                ..self.note.clone().unwrap_or_default()
            }),
        }
    }
}

/// A tool's document: the tokens of its name three times, of each parameter
/// name twice, and of its server name and description once.
fn document(server: &str, tool: &Tool) -> Vec<String> {
    let mut document = Vec::new();
    let name = tokens(&tool.name);
    for _ in 0..NAME_WEIGHT {
        document.extend(name.iter().cloned());
    }
    if let Some(Value::Object(properties)) = tool.input_schema.get("properties") {
        for parameter in properties.keys() {
            let parameter = tokens(parameter);
            for _ in 0..PARAMETER_WEIGHT {
                document.extend(parameter.iter().cloned());
            }
        }
    }
    document.extend(tokens(server));
    document.extend(tokens(tool.description.as_deref().unwrap_or("")));
    document
}

/// The search tokens of `text`.
fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for chunk in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        let chars = chunk.as_bytes();
        let mut i = 0;
        while i < chars.len() {
            let start = i;
            let c = chars[i];
            if c.is_ascii_digit() {
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
            } else if c.is_ascii_uppercase() {
                // An upper-case run is an acronym, but its last letter starts
                // a capitalized word that follows (`HTTPServer` → `HTTP`,
                // `Server`).
                let mut j = i;
                while j < chars.len() && chars[j].is_ascii_uppercase() {
                    j += 1;
                }
                // A plural acronym keeps its `s` (`APIs`, `URLsBy`, `IDs2`),
                // unless the `s` starts a lower-case word (`APIsearch`).
                let plural = j - i > 1
                    && chars.get(j) == Some(&b's')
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
            out.push(chunk[start..i].to_ascii_lowercase());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dis_001_tokens() {
        assert_eq!(tokens("getBaziDetail"), ["get", "bazi", "detail"]);
        assert_eq!(tokens("HTTPServer"), ["http", "server"]);
        assert_eq!(tokens("v2 s3-like"), ["v", "2", "s", "3", "like"]);
        assert_eq!(tokens("APIs"), ["apis"]);
        assert_eq!(tokens("getURLsByIDs"), ["get", "urls", "by", "ids"]);
        assert_eq!(tokens("IDs2"), ["ids", "2"]);
        assert_eq!(tokens("APIsearch"), ["ap", "isearch"]);
        assert!(tokens("  !!! é ").is_empty());
    }
}
