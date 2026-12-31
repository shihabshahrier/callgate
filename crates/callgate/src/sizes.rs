//! Size controls on tool results (DAT-002; rulings on #231).
//!
//! - `[limits] result_kb` bounds one direct or passthrough result the
//!   client gets. A `call_tool` answer is cut as EXE-004 cuts a script's
//!   output: its normalized text, redacted, at a character boundary at or
//!   below the limit, with EXE-004's notice line, the whole of it kept
//!   behind a handle a later script reads with `callgate.read_output`
//!   ([`text_answer`]).
//! - A passthrough result is cut block by block ([`blocks_answer`]): its
//!   size is its serialized JSON; text blocks are kept in order until the
//!   limit, the one that crosses it cut; a non-text block that does not
//!   fit becomes a text notice naming its type and size; `structuredContent`
//!   is dropped; a final text block says what was left out. In passthrough
//!   nothing is kept (`handle: null`). In `hybrid`, which offers
//!   `execute_code`, the whole result is kept, as its JSON.
//! - Either way a cut answer carries EXE-004's `truncated` object in
//!   `_meta["io.callgate/truncated"]`, and the journal's result record
//!   gets the same object, never the cut content.
//! - `[limits] run_results_mb` bounds what all of a script's tool results
//!   add up to, each counted as its JSON ([`json_len`]): the result that
//!   passes it never reaches the script, and the run ends with
//!   `limit_exceeded` and `limit: "results"` (`script.rs`).

use std::io;

use rmcp::model::{CallToolResult, ContentBlock, MetaObject, TextContent};
use serde::Serialize;
use serde_json::{Value, json};

use crate::script::{show, size};

/// `result_kb` when `[limits]` does not set it.
pub(crate) const DEFAULT_RESULT_KB: u64 = 64;

/// `run_results_mb` when `[limits]` does not set it.
pub(crate) const DEFAULT_RUN_RESULTS_MB: u64 = 64;

/// Where a cut answer carries its `truncated` object (ruling 4 on #231, and
/// the ruling on `call_tool`).
pub(crate) const TRUNCATED_META: &str = "io.callgate/truncated";

/// `structuredContent`'s key in a result's JSON, quoted, with its colon.
const STRUCTURED_KEY: &str = "\"structuredContent\":";

/// Keeps a cut result's whole text for a later script and returns its
/// handle (`None`: it could not be kept).
pub(crate) type Keep<'a> = Box<dyn FnOnce(String) -> Option<String> + Send + 'a>;

/// `[limits] result_kb` and `run_results_mb`, with their defaults applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SizeLimits {
    pub(crate) result_kb: u64,
    pub(crate) run_results_mb: u64,
}

impl Default for SizeLimits {
    fn default() -> Self {
        Self {
            result_kb: DEFAULT_RESULT_KB,
            run_results_mb: DEFAULT_RUN_RESULTS_MB,
        }
    }
}

impl SizeLimits {
    /// The limits a config sets, over the defaults.
    pub(crate) fn from_config(result_kb: Option<u64>, run_results_mb: Option<u64>) -> Self {
        let defaults = Self::default();
        Self {
            result_kb: result_kb.unwrap_or(defaults.result_kb),
            run_results_mb: run_results_mb.unwrap_or(defaults.run_results_mb),
        }
    }

    /// `result_kb`, in bytes: the most of one result the client gets.
    pub(crate) fn result_bytes(&self) -> usize {
        usize::try_from(self.result_kb.saturating_mul(1024)).unwrap_or(usize::MAX)
    }
}

/// A result as the client gets it, and how it was cut, for the journal.
#[derive(Debug)]
pub(crate) struct Shaped {
    pub(crate) result: CallToolResult,
    /// `{"handle", "total_bytes", "returned_bytes"}` when it was cut.
    pub(crate) truncated: Option<Value>,
    /// `{"depth", "limit"}` when its value nests deeper than a script is
    /// given (EXE-001, #788).
    pub(crate) too_deep: Option<Value>,
}

impl Shaped {
    /// `result`, not cut.
    pub(crate) fn whole(result: CallToolResult) -> Self {
        Self {
            result,
            truncated: None,
            too_deep: None,
        }
    }

    /// `result`, whose value nests `depth` levels, deeper than a script is
    /// given ([`callgate_proto::MAX_VALUE_DEPTH`], #788): its script gets an
    /// error in its place, and the journal's record says why.
    pub(crate) fn too_deep(result: CallToolResult, depth: usize) -> Self {
        Self {
            result,
            truncated: None,
            too_deep: Some(json!({"depth": depth, "limit": callgate_proto::MAX_VALUE_DEPTH})),
        }
    }

    /// `result`, cut as `truncated` says: the answer carries it in its
    /// `_meta`, and so does the journal's record.
    fn cut(mut result: CallToolResult, truncated: Value) -> Self {
        result
            .meta
            .get_or_insert_with(MetaObject::new)
            .0
            .insert(TRUNCATED_META.to_owned(), truncated.clone());
        Self {
            result,
            truncated: Some(truncated),
            too_deep: None,
        }
    }
}

/// `call_tool`'s answer of `text`, the tool's normalized result, redacted
/// (ruling on #231): past `max` bytes, its first bytes up to a character
/// boundary, then EXE-004's notice line, with the whole of it kept by
/// `keep`.
pub(crate) fn text_answer(text: String, max: usize, keep: Keep<'_>) -> Shaped {
    let shown = show(text, max, keep);
    match shown.notice {
        None => Shaped::whole(CallToolResult::success(vec![ContentBlock::text(
            shown.text,
        )])),
        Some(notice) => Shaped::cut(
            CallToolResult::success(vec![ContentBlock::text(format!(
                "{}\n{notice}",
                shown.text
            ))]),
            shown.truncated,
        ),
    }
}

/// [`cut_blocks`] of the result of a tool with no output schema.
#[cfg(test)]
pub(crate) fn blocks_answer(result: CallToolResult, max: usize, keep: Option<Keep<'_>>) -> Shaped {
    cut_blocks(result, max, keep, false)
}

/// A passthrough `result`, redacted, as the client gets it (item 3 of the
/// testability review on #231). Within `max` bytes of JSON it is unchanged.
/// Past them, the result's own framing is set aside first (N1 of the review
/// of #271), then its content blocks are kept in order while they fit; the
/// text block that crosses the limit is cut to fit, and nothing after it is
/// kept; a non-text block that does not fit becomes a short notice naming
/// its type and size, which counts against the limit too. Its
/// `structuredContent` is dropped, unless the tool has an output schema
/// (`typed`), which requires it (D1 of that review): then it is kept whole
/// and set aside before the blocks, or, when it alone does not fit, dropped
/// and the answer made an error. Its `_meta` is dropped when it no longer
/// fits. A final text block says what was left out and where the rest can
/// be read: in a script, when `keep` keeps the whole result as JSON
/// (`hybrid`), or nowhere (passthrough, `keep` `None`). `returned_bytes`
/// counts the JSON of the content blocks shown, whole or cut, and nothing
/// else.
pub(crate) fn cut_blocks(
    mut result: CallToolResult,
    max: usize,
    keep: Option<Keep<'_>>,
    typed: bool,
) -> Shaped {
    // The mark is callgate's: a server cannot set it.
    if let Some(meta) = &mut result.meta {
        meta.0.remove(TRUNCATED_META);
        if meta.0.is_empty() {
            result.meta = None;
        }
    }
    let total = json_len(&result);
    if total <= max {
        return Shaped::whole(result);
    }
    let whole = keep.map(|keep| (keep, serde_json::to_string(&result)));
    // The result's own framing (`isError`, `resultType`, the keys) is shown
    // whatever is cut, so it comes out of the room first.
    let framing = {
        let content = std::mem::take(&mut result.content);
        let structured = result.structured_content.take();
        let meta = result.meta.take();
        let bytes = json_len(&result);
        (result.content, result.structured_content, result.meta) = (content, structured, meta);
        bytes
    };
    let mut room = max.saturating_sub(framing);
    let mut returned = 0;
    let mut left_out = LeftOut::default();
    // D1: the `structuredContent` an output schema requires is kept whole
    // when it fits, before any block; when it alone does not, the answer is
    // an error, so the client shows the model one it can act on.
    let mut over_schema = None;
    if typed && let Some(structured) = &result.structured_content {
        // Its JSON, its key and the comma before it.
        let bytes = json_len(structured) + STRUCTURED_KEY.len() + 1;
        if bytes <= room {
            room -= bytes;
        } else {
            over_schema = Some(bytes);
        }
    }
    let mut full = false;
    let mut content = Vec::new();
    for block in std::mem::take(&mut result.content) {
        let kind = kind(&block);
        if full {
            left_out.dropped(kind);
            continue;
        }
        let bytes = json_len(&block);
        if bytes <= room {
            room -= bytes;
            returned += bytes;
            content.push(block);
            continue;
        }
        match block {
            ContentBlock::Text(text) => {
                // Text blocks are kept in order until the limit: the one that
                // crosses it is the last.
                full = true;
                match cut_text(text, room) {
                    Some((cut, bytes)) => {
                        returned += bytes;
                        content.push(ContentBlock::Text(cut));
                        left_out.text_cut = true;
                    }
                    None => left_out.dropped(kind),
                }
                room = 0;
            }
            _ => {
                let notice = ContentBlock::text(format!(
                    "[{kind} block of {} not shown: it does not fit in the result's limit]",
                    size(bytes)
                ));
                let notice_bytes = json_len(&notice);
                if notice_bytes <= room {
                    room -= notice_bytes;
                    content.push(notice);
                    left_out.replaced(kind);
                } else {
                    full = true;
                    left_out.dropped(kind);
                }
            }
        }
    }
    result.content = content;
    if (!typed || over_schema.is_some()) && result.structured_content.take().is_some() {
        left_out.structured = true;
    }
    if over_schema.is_some() {
        result.is_error = Some(true);
    }
    if let Some(meta) = &result.meta
        && json_len(meta) > room
    {
        result.meta = None;
        left_out.meta = true;
    }
    let (handle, rest) = match whole {
        None => (
            None,
            "Passthrough keeps no copy, so the rest cannot be read.".to_owned(),
        ),
        Some((keep, Ok(text))) => match keep(text) {
            Some(handle) => {
                let rest = format!(
                    "Read the whole result, as JSON, in a script with \
                     callgate.read_output(\"{handle}\", offset=0)"
                );
                (Some(handle), rest)
            }
            None => (None, "The rest could not be kept.".to_owned()),
        },
        Some((_, Err(_))) => (None, "The rest could not be kept.".to_owned()),
    };
    let error = over_schema.map_or_else(String::new, |bytes| {
        format!(
            " The structured content the tool's output schema requires is {} alone, over the \
             limit, so this answer is an error.",
            size(bytes)
        )
    });
    result.content.push(ContentBlock::text(format!(
        "[result truncated at the {} limit: {} of {} shown. Left out: {}.{error} {rest}]",
        size(max),
        size(returned),
        size(total),
        left_out.list(),
    )));
    Shaped::cut(
        result,
        json!({"handle": handle, "total_bytes": total, "returned_bytes": returned}),
    )
}

/// What a cut left out, for the final notice.
#[derive(Debug, Default)]
struct LeftOut {
    /// Blocks left out whole, by kind, in the order kinds were met.
    dropped: Vec<(&'static str, usize)>,
    /// Non-text blocks shown as a notice in their place, by kind.
    replaced: Vec<(&'static str, usize)>,
    text_cut: bool,
    structured: bool,
    meta: bool,
}

impl LeftOut {
    fn dropped(&mut self, kind: &'static str) {
        count(&mut self.dropped, kind);
    }

    fn replaced(&mut self, kind: &'static str) {
        count(&mut self.replaced, kind);
    }

    /// Each thing left out, joined: "the end of a text block, 2 image
    /// blocks, the structured content".
    fn list(&self) -> String {
        let mut items = Vec::new();
        if self.text_cut {
            items.push("the end of a text block".to_owned());
        }
        for (kind, n) in &self.replaced {
            items.push(blocks(*n, kind, " (noted in place)"));
        }
        for (kind, n) in &self.dropped {
            items.push(blocks(*n, kind, ""));
        }
        if self.structured {
            items.push("the structured content".to_owned());
        }
        if self.meta {
            items.push("the result's _meta".to_owned());
        }
        if items.is_empty() {
            "nothing but the size".to_owned()
        } else {
            items.join(", ")
        }
    }
}

fn count(counts: &mut Vec<(&'static str, usize)>, kind: &'static str) {
    match counts.iter_mut().find(|(k, _)| *k == kind) {
        Some((_, n)) => *n += 1,
        None => counts.push((kind, 1)),
    }
}

/// "an image block", "3 text blocks", with `note` after.
fn blocks(n: usize, kind: &str, note: &str) -> String {
    if n == 1 {
        let article = if kind.starts_with(['a', 'e', 'i', 'o', 'u']) {
            "an"
        } else {
            "a"
        };
        format!("{article} {kind} block{note}")
    } else {
        format!("{n} {kind} blocks{note}")
    }
}

/// A content block's type, as MCP names it.
fn kind(block: &ContentBlock) -> &'static str {
    match block {
        ContentBlock::Text(_) => "text",
        ContentBlock::Image(_) => "image",
        ContentBlock::Audio(_) => "audio",
        ContentBlock::Resource(_) => "resource",
        ContentBlock::ResourceLink(_) => "resource_link",
        // A kind a later rmcp adds.
        _ => "other",
    }
}

/// `content` cut so that, as a block, its JSON is at most `room` bytes,
/// at a character boundary, and that size; `None` when no character fits.
fn cut_text(mut content: TextContent, room: usize) -> Option<(TextContent, usize)> {
    let mut text = std::mem::take(&mut content.text);
    // The block's JSON with an empty text: each character adds its escape.
    let overhead = json_len(&ContentBlock::Text(content.clone()));
    let room = room.checked_sub(overhead)?;
    let (end, escaped) = escaped_prefix(&text, room);
    if end == 0 {
        return None;
    }
    text.truncate(end);
    content.text = text;
    Some((content, overhead + escaped))
}

/// The longest prefix of `text` whose JSON string escape is at most `room`
/// bytes: where it ends, and its escaped size.
fn escaped_prefix(text: &str, room: usize) -> (usize, usize) {
    let mut escaped = 0;
    for (at, c) in text.char_indices() {
        let next = escaped + escaped_len(c);
        if next > room {
            return (at, escaped);
        }
        escaped = next;
    }
    (text.len(), escaped)
}

/// How many bytes `c` takes inside a JSON string as `serde_json` writes it.
fn escaped_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if u32::from(c) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

/// The size of `value`'s compact JSON, counted without building it.
pub(crate) fn json_len(value: &impl Serialize) -> usize {
    let mut counter = Counter(0);
    match serde_json::to_writer(&mut counter, value) {
        Ok(()) => counter.0,
        // Nothing callgate serializes fails; were it to, it counts as
        // larger than any limit.
        Err(_) => usize::MAX,
    }
}

/// An `io::Write` that only counts.
struct Counter(usize);

impl io::Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rmcp::model::ImageContent;

    use super::*;

    fn never() -> Keep<'static> {
        Box::new(|_| None)
    }

    fn texts(result: &CallToolResult) -> Vec<String> {
        result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|t| t.text.clone()))
            .collect()
    }

    #[test]
    fn dat_002_escaped_lengths_match_serde_json() {
        let mut chars: Vec<char> = (0u32..0x80).filter_map(char::from_u32).collect();
        chars.extend(['é', '€', '😀', '\u{2028}', '\u{7f}', '\u{10ffff}']);
        for c in chars {
            let written = serde_json::to_string(&c.to_string()).expect("json").len() - 2;
            assert_eq!(escaped_len(c), written, "{c:?}");
        }
    }

    #[test]
    fn dat_002_json_len_counts_the_compact_json() {
        let value = json!({"a": [1, "two\n", null], "é": {"x": 1.5}});
        assert_eq!(json_len(&value), value.to_string().len());
    }

    #[test]
    fn dat_002_a_text_answer_is_cut_with_exe_004s_notice() {
        let shaped = text_answer("x".repeat(3000), 1024, Box::new(|_| Some("out_H".into())));
        assert_eq!(
            texts(&shaped.result),
            [format!(
                "{}\n[output truncated: 1 KB of 2.9 KB shown. Read more in a script with \
                 callgate.read_output(\"out_H\", offset=1024)]",
                "x".repeat(1024)
            )]
        );
        let truncated = json!({"handle": "out_H", "total_bytes": 3000, "returned_bytes": 1024});
        assert_eq!(shaped.truncated, Some(truncated.clone()));
        assert_eq!(
            shaped.result.meta.expect("meta").0.get(TRUNCATED_META),
            Some(&truncated)
        );
        // Within the limit: unchanged, no mark, nothing kept.
        let shaped = text_answer("short".into(), 1024, Box::new(|_| panic!("kept")));
        assert_eq!(texts(&shaped.result), ["short"]);
        assert!(shaped.result.meta.is_none() && shaped.truncated.is_none());
    }

    #[test]
    fn dat_002_blocks_within_the_limit_are_unchanged() {
        let mut result = CallToolResult::success(vec![ContentBlock::text("hello")]);
        result.structured_content = Some(json!({"k": 1}));
        let shaped = blocks_answer(result.clone(), 1024, None);
        assert_eq!(shaped.result, result);
        assert!(shaped.truncated.is_none());
    }

    /// Tester's review of #271: a result of exactly the limit is within it,
    /// on both paths, and one byte more is cut ("over the per-result
    /// limit", criterion 1).
    #[test]
    fn dat_002_a_result_of_exactly_the_limit_is_whole() {
        let result = CallToolResult::success(vec![ContentBlock::text("x".repeat(300))]);
        let exact = json_len(&result);
        let shaped = blocks_answer(result.clone(), exact, None);
        assert_eq!(shaped.result, result, "exactly {exact} bytes");
        assert!(shaped.truncated.is_none());
        let shaped = blocks_answer(result.clone(), exact - 1, None);
        assert!(shaped.truncated.is_some(), "one byte over");

        let shaped = text_answer("y".repeat(1024), 1024, Box::new(|_| panic!("kept")));
        assert_eq!(texts(&shaped.result), ["y".repeat(1024)]);
        assert!(shaped.truncated.is_none());
        let shaped = text_answer("y".repeat(1025), 1024, never());
        assert!(shaped.truncated.is_some(), "one byte over");
    }

    #[test]
    fn dat_002_a_server_cannot_set_the_mark() {
        let mut result = CallToolResult::success(vec![ContentBlock::text("hello")]);
        let mut meta = MetaObject::new();
        meta.0
            .insert(TRUNCATED_META.into(), json!({"handle": "out_FAKE"}));
        meta.0.insert("other".into(), json!(1));
        result.meta = Some(meta);
        let shaped = blocks_answer(result, 1024, None);
        let meta = shaped.result.meta.expect("meta");
        assert_eq!(meta.0.get(TRUNCATED_META), None);
        assert_eq!(meta.0.get("other"), Some(&json!(1)));
    }

    #[test]
    fn dat_002_blocks_are_cut_in_order_and_bounded() {
        // A 300-byte text, a 400-byte image, a text with escapes, and
        // structured content, under a 600-byte limit.
        let image = ContentBlock::Image(ImageContent::new("A".repeat(400), "image/png"));
        let mut result = CallToolResult::success(vec![
            ContentBlock::text("a".repeat(300)),
            image,
            ContentBlock::text("\"\n".repeat(400)),
        ]);
        result.structured_content = Some(json!({"parts": 3}));
        let shaped = blocks_answer(result, 600, None);
        let texts = texts(&shaped.result);
        assert_eq!(texts[0], "a".repeat(300));
        assert!(texts[1].starts_with("[image block of "), "{texts:?}");
        assert!(
            texts[2].starts_with("\"\n") && texts[2].len() < 800,
            "{texts:?}"
        );
        let notice = texts.last().expect("a notice");
        assert!(
            notice.contains("the end of a text block")
                && notice.contains("an image block (noted in place)")
                && notice.contains("the structured content")
                && notice.contains("Passthrough keeps no copy"),
            "{notice}"
        );
        assert!(shaped.result.structured_content.is_none());
        let truncated = shaped.truncated.expect("cut");
        assert_eq!(truncated["handle"], Value::Null);
        let returned = truncated["returned_bytes"].as_u64().expect("returned");
        assert!(returned <= 600, "{truncated}");
        // Everything but the final notice and the mark is within the limit.
        let mut kept = shaped.result.clone();
        kept.content.pop();
        kept.meta = None;
        let blocks: usize = kept.content.iter().map(json_len).sum();
        assert!(blocks <= 600, "{blocks}");
    }

    #[test]
    fn dat_002_the_results_framing_comes_out_of_the_room() {
        // N1 of the review of #271: a block that fits the limit alone, in a
        // result its framing puts over it, is cut, so what is shown before
        // the final notice, framing included, stays within the limit.
        let block = ContentBlock::text("w".repeat(1000));
        let max = json_len(&block) + 5;
        let result = CallToolResult::success(vec![block]);
        assert!(json_len(&result) > max);
        let shaped = blocks_answer(result, max, None);
        let mut shown = shaped.result.clone();
        shown.content.pop();
        shown.meta = None;
        assert!(json_len(&shown) <= max, "{} > {max}", json_len(&shown));
        assert!(texts(&shown)[0].len() < 1000);
    }

    #[test]
    fn dat_002_typed_structured_content_is_kept_or_the_cut_is_an_error() {
        // D1 of the review of #271.
        let mut result = CallToolResult::success(vec![ContentBlock::text("t".repeat(3000))]);
        result.structured_content = Some(json!({"kind": "report"}));
        let kept = cut_blocks(result.clone(), 1024, None, true);
        assert_eq!(
            kept.result.structured_content,
            Some(json!({"kind": "report"}))
        );
        assert_ne!(kept.result.is_error, Some(true));
        let untyped = cut_blocks(result, 1024, None, false);
        assert_eq!(untyped.result.structured_content, None);
        let mut over = CallToolResult::success(vec![ContentBlock::text("short")]);
        over.structured_content = Some(json!({"kind": "k".repeat(2000)}));
        let error = cut_blocks(over, 1024, None, true);
        assert_eq!(error.result.is_error, Some(true));
        assert_eq!(error.result.structured_content, None);
        let notice = texts(&error.result).pop().expect("notice");
        assert!(notice.contains("output schema requires"), "{notice}");
    }

    #[test]
    fn dat_002_many_blocks_past_the_limit_add_no_notice_each() {
        // A server cannot get past the limit with many blocks that each
        // become a notice: once a notice does not fit, the rest are counted.
        let blocks: Vec<ContentBlock> = (0..10_000)
            .map(|_| ContentBlock::Image(ImageContent::new("A".repeat(100), "image/png")))
            .collect();
        let shaped = blocks_answer(CallToolResult::success(blocks), 1024, None);
        let total: usize = shaped.result.content.iter().map(json_len).sum();
        assert!(total < 2048, "{total}");
        let notice = texts(&shaped.result).pop().expect("notice");
        assert!(notice.contains("image blocks"), "{notice}");
    }

    #[test]
    fn dat_002_hybrid_keeps_the_whole_result_as_json() {
        let result = CallToolResult::success(vec![ContentBlock::text("z".repeat(5000))]);
        let whole = serde_json::to_string(&result).expect("json");
        let kept = std::sync::Arc::new(std::sync::Mutex::new(None));
        let into = kept.clone();
        let shaped = blocks_answer(
            result,
            1024,
            Some(Box::new(move |text| {
                *into.lock().expect("lock") = Some(text);
                Some("out_W".into())
            })),
        );
        assert_eq!(kept.lock().expect("lock").as_deref(), Some(whole.as_str()));
        let truncated = shaped.truncated.expect("cut");
        assert_eq!(truncated["handle"], "out_W");
        assert_eq!(truncated["total_bytes"], whole.len());
        let notice = texts(&shaped.result).pop().expect("notice");
        assert!(
            notice.contains("callgate.read_output(\"out_W\", offset=0)"),
            "{notice}"
        );
        // A result that cannot be kept says so.
        let result = CallToolResult::success(vec![ContentBlock::text("z".repeat(5000))]);
        let shaped = blocks_answer(result, 1024, Some(never()));
        let notice = texts(&shaped.result).pop().expect("notice");
        assert!(notice.contains("could not be kept"), "{notice}");
    }
}
