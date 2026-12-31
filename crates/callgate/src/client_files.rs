//! Where the server entries are in an MCP client's config file, for
//! `callgate init` (CON-002, #17): the byte spans of the entries in JSON,
//! JSONC, TOML and goose's YAML ([`yaml`]), and the edits that take imported entries out and put one
//! callgate entry in their place, or put them back for `--undo`.
//!
//! An entry is its key (JSON) or its header (TOML) through the last line of
//! its last value (8112692341); in TOML its sub-tables, wherever they stand,
//! are pieces of it too. Text between entries, comments included, is part of
//! no entry and stays. Entries next to each other with only white space
//! between them form a run, which goes out and comes back whole.
//!
//! Nothing here reads a value for its meaning: the caller parses the whole
//! file strictly, and checks that the edited text reads as it means to
//! (8109468138, point 1). Client files are untrusted input. Every function
//! takes any text without panicking, in time linear in its length, and the
//! fuzz targets `init_jsonc_spans`, `init_toml_spans` and `init_yaml_spans`
//! check the edits.

use std::collections::BTreeSet;
use std::ops::Range;

use serde_json::Value;
use toml_parser::parser::{Event, EventKind, RecursionGuard, parse_document};
use toml_parser::{ParseError, Raw, Source};

pub mod yaml;

/// goose's system file, `/etc/goose/config.yaml` on a Unix-like system,
/// which a test cannot write: in a build for tests (`test-hooks`) only,
/// `CALLGATE_TEST_GOOSE_SYSTEM_CONFIG` names it instead, as goose's own
/// tests do with `GOOSE_TEST_SYSTEM_CONFIG_PATH` (8115030105). `None` in
/// every other build, and when the variable is unset.
#[must_use]
pub fn test_goose_system_config() -> Option<std::path::PathBuf> {
    #[cfg(feature = "test-hooks")]
    {
        std::env::var_os("CALLGATE_TEST_GOOSE_SYSTEM_CONFIG").map(std::path::PathBuf::from)
    }
    #[cfg(not(feature = "test-hooks"))]
    {
        None
    }
}

// --- JSONC ---------------------------------------------------------------------------

/// `text` with every `//` and `/* */` comment, and every comma after the
/// last item of an object or an array, replaced by spaces of the same byte
/// length. Newlines inside a comment stay, so every offset and line stays
/// where it was, and the result is JSON when `text` is JSONC. A `//` or
/// `/*` inside a string is not a comment, and an escaped quote does not end
/// a string. `None` when a block comment does not end.
pub fn blank_jsonc(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => at = past_string(bytes, at),
            b'/' if bytes.get(at + 1) == Some(&b'/') => {
                while at < bytes.len() && bytes[at] != b'\n' {
                    blank(&mut out, at);
                    at += 1;
                }
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                let start = at;
                at += 2;
                loop {
                    if at + 1 >= bytes.len() {
                        return None;
                    }
                    if bytes[at] == b'*' && bytes[at + 1] == b'/' {
                        at += 2;
                        break;
                    }
                    at += 1;
                }
                for byte in start..at {
                    blank(&mut out, byte);
                }
            }
            _ => at += 1,
        }
    }
    // A comma whose next character, past white space, closes an object or
    // an array, after a value: `[1,]`, but not `[,]` or `[1,,]`.
    let mut at = 0;
    let mut last = None;
    while at < out.len() {
        match out[at] {
            b'"' => {
                at = past_string(&out, at);
                last = Some(b'"');
                continue;
            }
            byte if is_space(byte) => {}
            b',' => {
                let next = out[at + 1..].iter().find(|byte| !is_space(**byte));
                if matches!(next, Some(b'}' | b']'))
                    && !matches!(last, None | Some(b'[' | b'{' | b','))
                {
                    out[at] = b' ';
                } else {
                    last = Some(b',');
                }
            }
            byte => last = Some(byte),
        }
        at += 1;
    }
    // Only whole characters were replaced, each by spaces.
    String::from_utf8(out).ok()
}

/// One byte of a comment, blanked: a space, unless it ends a line.
fn blank(out: &mut [u8], at: usize) {
    if !matches!(out[at], b'\n' | b'\r') {
        out[at] = b' ';
    }
}

/// The offset just past the string that starts at `at`, or the end.
fn past_string(bytes: &[u8], at: usize) -> usize {
    let mut at = at + 1;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b'"' => return at + 1,
            _ => at += 1,
        }
    }
    bytes.len()
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

// --- JSON spans ----------------------------------------------------------------------

/// One member of a JSON object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its key, decoded.
    pub key: String,
    /// Where its key's opening quote is.
    pub key_start: usize,
    /// Its value.
    pub value: Range<usize>,
    /// The comma after it, when another member follows.
    pub comma: Option<usize>,
}

// TRU-003 (I6): the JSON and JSONC scanner reads a client's file, which
// callgate did not write, and `init` edits that file by its spans, so it has
// a fuzz target (`init_jsonc_spans`).
impl callgate_proto::UntrustedParser for Member {}

/// The byte range of the value at `keys` (object keys from the top) in
/// `text`, which is valid JSON. Of keys that repeat, the last counts, as it
/// does for the parser.
pub fn value_span(text: &str, keys: &[String]) -> Option<Range<usize>> {
    Scanner { text, at: 0 }.find(keys)
}

/// The members of the object at `keys` in `text`, which is valid JSON (a
/// JSONC text once [blanked](blank_jsonc)), in order; `None` when no object
/// is there.
pub fn object_members(text: &str, keys: &[String]) -> Option<Vec<Member>> {
    let at = if keys.is_empty() {
        0
    } else {
        value_span(text, keys)?.start
    };
    Scanner { text, at }.members()
}

/// Walks valid JSON text without building values.
struct Scanner<'a> {
    text: &'a str,
    at: usize,
}

impl Scanner<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn whitespace(&mut self) {
        while self.peek().is_some_and(is_space) {
            self.at += 1;
        }
    }

    /// Skips the string that starts here.
    fn string(&mut self) -> Option<()> {
        if self.peek()? != b'"' {
            return None;
        }
        self.at += 1;
        loop {
            match self.peek()? {
                b'\\' => self.at += 2,
                b'"' => {
                    self.at += 1;
                    return Some(());
                }
                _ => self.at += 1,
            }
        }
    }

    /// Skips the value that starts here, after whitespace, and returns its
    /// range.
    fn value(&mut self) -> Option<Range<usize>> {
        self.whitespace();
        let start = self.at;
        match self.peek()? {
            b'"' => self.string()?,
            b'{' | b'[' => {
                let mut depth = 0usize;
                loop {
                    match self.peek()? {
                        b'"' => {
                            self.string()?;
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.checked_sub(1)?;
                            if depth == 0 {
                                self.at += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    self.at += 1;
                }
            }
            _ => {
                while !matches!(
                    self.peek(),
                    None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                ) {
                    self.at += 1;
                }
            }
        }
        Some(start..self.at)
    }

    /// The key that starts here, and the offset of its opening quote, past
    /// its `:`.
    fn key(&mut self) -> Option<(String, usize)> {
        let start = self.at;
        self.string()?;
        let key: String = serde_json::from_str(self.text.get(start..self.at)?).ok()?;
        self.whitespace();
        if self.peek()? != b':' {
            return None;
        }
        self.at += 1;
        Some((key, start))
    }

    /// The range of the value at `keys`, from here.
    fn find(&mut self, keys: &[String]) -> Option<Range<usize>> {
        let Some((first, rest)) = keys.split_first() else {
            return self.value();
        };
        self.whitespace();
        if self.peek()? != b'{' {
            return None;
        }
        self.at += 1;
        let mut found = None;
        loop {
            self.whitespace();
            match self.peek()? {
                b'}' => return found,
                b',' => {
                    self.at += 1;
                    continue;
                }
                _ => {}
            }
            let (key, _) = self.key()?;
            if key == *first {
                found = Scanner {
                    text: self.text,
                    at: self.at,
                }
                .find(rest);
            }
            self.value()?;
        }
    }

    /// The members of the object that starts here, after whitespace.
    fn members(&mut self) -> Option<Vec<Member>> {
        self.whitespace();
        if self.peek()? != b'{' {
            return None;
        }
        self.at += 1;
        let mut members: Vec<Member> = Vec::new();
        loop {
            self.whitespace();
            match self.peek()? {
                b'}' => return Some(members),
                b',' => {
                    if let Some(last) = members.last_mut() {
                        last.comma = Some(self.at);
                    }
                    self.at += 1;
                    continue;
                }
                _ => {}
            }
            let (key, key_start) = self.key()?;
            let value = self.value()?;
            members.push(Member {
                key,
                key_start,
                value,
                comma: None,
            });
        }
    }
}

/// `value` as JSON to put at `span` of `text`: on one line where the old
/// value was on one line, otherwise pretty-printed with the old value's
/// indentation and line ending, so the file keeps its layout.
pub fn render_value(text: &str, span: &Range<usize>, value: &Value) -> String {
    let old = text.get(span.clone()).unwrap_or_default();
    if !old.contains('\n') {
        return value.to_string();
    }
    let newline = if old.contains("\r\n") { "\r\n" } else { "\n" };
    let leading = |line: &str| -> String {
        line.chars()
            .take_while(|c| matches!(c, ' ' | '\t'))
            .collect()
    };
    let line_start = text[..span.start].rfind('\n').map_or(0, |at| at + 1);
    let indent = leading(&text[line_start..span.start]);
    let unit = old
        .lines()
        .nth(1)
        .map(leading)
        .and_then(|inner| inner.strip_prefix(indent.as_str()).map(str::to_owned))
        .filter(|unit| !unit.is_empty())
        .unwrap_or_else(|| "  ".to_owned());
    let pretty = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    let lines: Vec<String> = pretty
        .lines()
        .enumerate()
        .map(|(n, line)| {
            // serde_json indents by two spaces per level, and a line never
            // starts inside a string.
            let rest = line.trim_start_matches(' ');
            let depth = (line.len() - rest.len()) / 2;
            let outer = if n == 0 { "" } else { indent.as_str() };
            format!("{outer}{}{rest}", unit.repeat(depth))
        })
        .collect();
    lines.join(newline)
}

// --- the JSON edit -------------------------------------------------------------------

/// One servers object of a JSON file to edit: where it is, as object keys
/// from the top, and the keys of the entries that go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonSection {
    pub keys: Vec<String>,
    pub removed: BTreeSet<String>,
}

/// An edited text, and what changed in it: the ranges of the original
/// that are gone, and the text put in at each offset of the original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Splice {
    pub text: String,
    pub deleted: Vec<Range<usize>>,
    pub inserted: Vec<(usize, String)>,
}

/// `original` with the entries each section names taken out, and one entry,
/// `key` with `value`, in the place of the first of them. `blanked` is
/// `original` as JSON ([`blank_jsonc`] of it, for JSONC; the same text for
/// JSON).
///
/// The entries go with the comma that ties each to the next. The white
/// space inside a run goes with it, and a later run alone on its lines takes
/// those lines with it. A kept entry that is now the last loses its comma.
/// Every other byte stays. `None` when a section's object is not there or
/// none of its entries goes.
pub fn splice_json(
    original: &str,
    blanked: &str,
    sections: &[JsonSection],
    key: &str,
    value: &Value,
) -> Option<Splice> {
    if original.len() != blanked.len() {
        return None;
    }
    let bytes = original.as_bytes();
    let mut gone = vec![false; bytes.len()];
    let mut inserted = Vec::new();
    for section in sections {
        let members = object_members(blanked, &section.keys)?;
        let removed: Vec<bool> = members
            .iter()
            .map(|member| section.removed.contains(&member.key))
            .collect();
        let first = removed.iter().position(|removed| *removed)?;
        let last_kept = removed.iter().rposition(|removed| !removed);
        let kept_after = |index: usize| last_kept.is_some_and(|last| last > index);
        for (n, (a, b)) in json_runs(bytes, &members, &removed).into_iter().enumerate() {
            let mut range = members[a].key_start..members[b].value.end;
            let comma = members[b].comma;
            if n > 0
                && let Some(lines) = own_lines(bytes, range.clone(), comma)
            {
                range = lines;
            }
            gone[range].fill(true);
            if let Some(comma) = comma {
                gone[comma] = true;
            }
        }
        for (index, member) in members.iter().enumerate() {
            if let Some(comma) = member.comma
                && !removed[index]
                && index > first
                && !kept_after(index)
            {
                gone[comma] = true;
            }
        }
        let mut text = format!(
            "{}: {}",
            Value::String(key.to_owned()),
            render_value(original, &members[first].value, value)
        );
        if kept_after(first) {
            text.push(',');
        }
        inserted.push((members[first].key_start, text));
    }
    build(bytes, &gone, inserted)
}

/// The runs of `removed` members, as (first, last) indexes: next to each
/// other, with only white space (and the comma) between them.
fn json_runs(bytes: &[u8], members: &[Member], removed: &[bool]) -> Vec<(usize, usize)> {
    let mut runs = Vec::new();
    let mut index = 0;
    while index < members.len() {
        if removed[index] {
            let first = index;
            while index + 1 < members.len()
                && removed[index + 1]
                && (members[index].value.end..members[index + 1].key_start)
                    .all(|at| Some(at) == members[index].comma || is_space(bytes[at]))
            {
                index += 1;
            }
            runs.push((first, index));
        }
        index += 1;
    }
    runs
}

/// The whole lines `range` stands on, through the newline after it, when
/// nothing else is on them (white space aside, and `comma`, which goes
/// too).
fn own_lines(bytes: &[u8], range: Range<usize>, comma: Option<usize>) -> Option<Range<usize>> {
    let start = bytes[..range.start]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |at| at + 1);
    if !bytes[start..range.start]
        .iter()
        .all(|byte| matches!(byte, b' ' | b'\t'))
    {
        return None;
    }
    let mut at = range.end;
    while at < bytes.len() && bytes[at] != b'\n' {
        if Some(at) != comma && !matches!(bytes[at], b' ' | b'\t' | b'\r') {
            return None;
        }
        at += 1;
    }
    (at < bytes.len()).then_some(start..at + 1)
}

/// `bytes` without the `gone` ones, with each insertion before the byte
/// at its offset.
fn build(bytes: &[u8], gone: &[bool], mut inserted: Vec<(usize, String)>) -> Option<Splice> {
    inserted.sort_by_key(|(at, _)| *at);
    let mut out = Vec::with_capacity(bytes.len());
    let mut deleted: Vec<Range<usize>> = Vec::new();
    let mut next = inserted.iter().peekable();
    for (at, byte) in bytes.iter().enumerate() {
        while let Some((_, text)) = next.next_if(|(offset, _)| *offset == at) {
            out.extend_from_slice(text.as_bytes());
        }
        if gone[at] {
            match deleted.last_mut() {
                Some(range) if range.end == at => range.end = at + 1,
                _ => deleted.push(at..at + 1),
            }
        } else {
            out.push(*byte);
        }
    }
    for (_, text) in next {
        out.extend_from_slice(text.as_bytes());
    }
    Some(Splice {
        text: String::from_utf8(out).ok()?,
        deleted,
        inserted,
    })
}

/// `current`, in which an earlier [`splice_json`] of `backup` put the entry
/// `key` into each section, with that entry replaced by the entries taken
/// out of `backup`: each run as its text there, the runs in their order,
/// each after a comma and the white space that stood before it. Text that
/// stood between runs stays where the splice left it, after them. `None`
/// when a section does not hold exactly one `key` entry, or `backup` holds
/// none of the section's entries.
pub fn unsplice_json(
    current: &str,
    current_blanked: &str,
    backup: &str,
    backup_blanked: &str,
    sections: &[JsonSection],
    key: &str,
) -> Option<String> {
    if current.len() != current_blanked.len() || backup.len() != backup_blanked.len() {
        return None;
    }
    let bytes = backup.as_bytes();
    let mut edits = Vec::new();
    for section in sections {
        let members = object_members(current_blanked, &section.keys)?;
        let mut entries = members.iter().filter(|member| member.key == key);
        let entry = entries.next()?;
        if entries.next().is_some() {
            return None;
        }
        let originals = object_members(backup_blanked, &section.keys)?;
        let removed: Vec<bool> = originals
            .iter()
            .map(|member| section.removed.contains(&member.key))
            .collect();
        let mut text = String::new();
        for (n, (a, b)) in json_runs(bytes, &originals, &removed)
            .into_iter()
            .enumerate()
        {
            let start = originals[a].key_start;
            if n > 0 {
                text.push(',');
                text.push_str(&backup[space_before(bytes, start)..start]);
            }
            text.push_str(&backup[start..originals[b].value.end]);
        }
        if text.is_empty() {
            return None;
        }
        edits.push((entry.key_start..entry.value.end, text));
    }
    splice_text(current, edits)
}

/// Where the white space just before `at` starts.
fn space_before(bytes: &[u8], at: usize) -> usize {
    bytes[..at]
        .iter()
        .rposition(|byte| !is_space(*byte))
        .map_or(0, |last| last + 1)
}

/// `text` with each range replaced; `None` when two overlap.
fn splice_text(text: &str, mut edits: Vec<(Range<usize>, String)>) -> Option<String> {
    edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    let mut out = text.to_owned();
    let mut bound = text.len();
    for (range, new) in edits {
        if range.end > bound || !out.is_char_boundary(range.start) {
            return None;
        }
        bound = range.start;
        out.replace_range(range, &new);
    }
    Some(out)
}

// --- TOML spans ----------------------------------------------------------------------

/// The table Codex keeps its servers in.
pub const TOML_SERVERS: &str = "mcp_servers";

/// One server entry of a TOML file: its name, and its pieces, its
/// `[mcp_servers.<name>]` table and every `[mcp_servers.<name>.*]` table,
/// each from its header's line through the line of its last value, in file
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlEntry {
    pub name: String,
    pub pieces: Vec<Range<usize>>,
}

// TRU-003 (I6): the TOML scanner reads Codex's `config.toml`, which callgate
// did not write, and `init` edits that file by its spans, so it has a fuzz
// target (`init_toml_spans`).
impl callgate_proto::UntrustedParser for TomlEntry {}

/// Why the servers of a TOML file cannot be found by their spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TomlShape {
    /// The text is not TOML.
    NotToml,
    /// `mcp_servers`, or a server in it, is an inline table or dotted keys,
    /// not `[mcp_servers.<name>]` tables.
    NotTables,
    /// `mcp_servers`, or a server in it, is an array of tables.
    ArrayOfTables,
}

/// The server entries of `text`, in the order their first pieces stand.
/// Text that `toml` itself refuses is `NotToml`: the scan reads syntax
/// only, and would read a string with no closing quote, or a table given
/// twice, its own way.
pub fn toml_entries(text: &str) -> Result<Vec<TomlEntry>, TomlShape> {
    if toml::de::DeTable::parse(text).is_err() {
        return Err(TomlShape::NotToml);
    }
    let source = Source::new(text);
    let tokens = source.lex().into_vec();
    let mut events: Vec<Event> = Vec::new();
    let mut errors: Vec<ParseError> = Vec::new();
    {
        // The depth `toml` itself allows.
        let mut guarded = RecursionGuard::new(&mut events, 80);
        parse_document(&tokens, &mut guarded, &mut errors);
    }
    if !errors.is_empty() || events.iter().any(|event| event.kind() == EventKind::Error) {
        return Err(TomlShape::NotToml);
    }
    let mut entries: Vec<TomlEntry> = Vec::new();
    // The servers table's piece being read, and whether it holds values.
    let mut current: Option<(Option<usize>, bool)> = None;
    let mut at = 0;
    while at < events.len() {
        let event = &events[at];
        match event.kind() {
            EventKind::StdTableOpen | EventKind::ArrayTableOpen => {
                let array = event.kind() == EventKind::ArrayTableOpen;
                let open = event.span().start();
                // A header starts its line. One after a lone carriage
                // return, which is no line break, would share a line with
                // what stands before it, and pieces would overlap.
                let before = &text.as_bytes()[line_start(text, open)..open];
                if before.iter().any(|byte| !matches!(byte, b' ' | b'\t')) {
                    return Err(TomlShape::NotToml);
                }
                let mut path = Vec::new();
                at += 1;
                while at < events.len()
                    && !matches!(
                        events[at].kind(),
                        EventKind::StdTableClose | EventKind::ArrayTableClose
                    )
                {
                    if events[at].kind() == EventKind::SimpleKey {
                        path.push(decode_key(&source, &events[at])?);
                    }
                    at += 1;
                }
                let close = events.get(at).ok_or(TomlShape::NotToml)?.span().end();
                at += 1;
                current = None;
                if path.first().map(String::as_str) != Some(TOML_SERVERS) {
                    continue;
                }
                if array && path.len() <= 2 {
                    return Err(TomlShape::ArrayOfTables);
                }
                let piece = line_start(text, open)..line_end(text, close);
                let Some(name) = path.get(1) else {
                    current = Some((None, false));
                    continue;
                };
                let index = match entries.iter().position(|entry| entry.name == *name) {
                    Some(index) => index,
                    None => {
                        entries.push(TomlEntry {
                            name: name.clone(),
                            pieces: Vec::new(),
                        });
                        entries.len() - 1
                    }
                };
                entries[index].pieces.push(piece);
                current = Some((Some(index), false));
            }
            EventKind::SimpleKey => {
                let first = decode_key(&source, event)?;
                while at < events.len() && events[at].kind() != EventKind::KeyValSep {
                    at += 1;
                }
                let end = value_end(&events, &mut at).ok_or(TomlShape::NotToml)?;
                match &mut current {
                    // A key and value in the root table.
                    None if events_before_any_table(&events, at) => {
                        if first == TOML_SERVERS {
                            return Err(TomlShape::NotTables);
                        }
                    }
                    None => {}
                    // Values in `[mcp_servers]` itself are servers as
                    // inline tables or dotted keys.
                    Some((None, _)) => return Err(TomlShape::NotTables),
                    Some((Some(index), _)) => {
                        let piece = entries[*index]
                            .pieces
                            .last_mut()
                            .ok_or(TomlShape::NotToml)?;
                        piece.end = line_end(text, end);
                    }
                }
            }
            _ => at += 1,
        }
    }
    Ok(entries)
}

/// Whether no table header comes before event `at`.
fn events_before_any_table(events: &[Event], at: usize) -> bool {
    !events[..at.min(events.len())].iter().any(|event| {
        matches!(
            event.kind(),
            EventKind::StdTableOpen | EventKind::ArrayTableOpen
        )
    })
}

/// The end of the value after the `=` at `at`, leaving `at` past it.
fn value_end(events: &[Event], at: &mut usize) -> Option<usize> {
    *at += 1;
    let mut depth = 0usize;
    while *at < events.len() {
        let event = &events[*at];
        *at += 1;
        match event.kind() {
            EventKind::ArrayOpen | EventKind::InlineTableOpen => depth += 1,
            EventKind::ArrayClose | EventKind::InlineTableClose => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(event.span().end());
                }
            }
            EventKind::Scalar if depth == 0 => return Some(event.span().end()),
            _ => {}
        }
    }
    None
}

fn decode_key(source: &Source<'_>, event: &Event) -> Result<String, TomlShape> {
    let raw = source.get(event.span()).ok_or(TomlShape::NotToml)?;
    let raw = Raw::new_unchecked(raw.as_str(), event.encoding(), event.span());
    let mut key = String::new();
    let mut errors: Vec<ParseError> = Vec::new();
    raw.decode_key(&mut key, &mut errors);
    if errors.is_empty() {
        Ok(key)
    } else {
        Err(TomlShape::NotToml)
    }
}

/// Where the line holding `at` starts.
fn line_start(text: &str, at: usize) -> usize {
    text.as_bytes()[..at.min(text.len())]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |newline| newline + 1)
}

/// Just past the newline that ends the line holding `at`, or the end.
fn line_end(text: &str, at: usize) -> usize {
    let at = at.min(text.len());
    text.as_bytes()[at..]
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(text.len(), |newline| at + newline + 1)
}

// --- the TOML edit -------------------------------------------------------------------

/// The runs of the pieces of the `removed` entries: pieces next to each
/// other with only white space between them, as ranges of `text`.
fn toml_runs(text: &str, entries: &[TomlEntry], removed: &BTreeSet<String>) -> Vec<Range<usize>> {
    let mut pieces: Vec<Range<usize>> = entries
        .iter()
        .filter(|entry| removed.contains(&entry.name))
        .flat_map(|entry| entry.pieces.iter().cloned())
        .collect();
    pieces.sort_by_key(|piece| piece.start);
    let bytes = text.as_bytes();
    let mut runs: Vec<Range<usize>> = Vec::new();
    for piece in pieces {
        match runs.last_mut() {
            Some(run)
                if run.end <= piece.start
                    && bytes[run.end..piece.start]
                        .iter()
                        .all(|byte| is_space(*byte)) =>
            {
                run.end = piece.end;
            }
            _ => runs.push(piece),
        }
    }
    runs
}

/// `text` with the pieces of the `removed` entries taken out, and `entry`
/// (whole lines, ending with a newline) in the place of the first of them.
/// The white space inside a run goes with it; every other byte stays. The
/// entry's newlines are the file's (`\r\n` when the first run's last line
/// ends so). `None` when none of the entries goes.
pub fn splice_toml(
    text: &str,
    entries: &[TomlEntry],
    removed: &BTreeSet<String>,
    entry: &str,
) -> Option<Splice> {
    let runs = toml_runs(text, entries, removed);
    let first = runs.first()?.clone();
    let mut gone = vec![false; text.len()];
    for run in &runs {
        gone[run.clone()].fill(true);
    }
    let entry = if text[first].ends_with("\r\n") {
        entry.replace('\n', "\r\n")
    } else {
        entry.to_owned()
    };
    build(text.as_bytes(), &gone, vec![(runs[0].start, entry)])
}

/// `current`, in which an earlier [`splice_toml`] of `backup` put the entry
/// named `name`, with that entry replaced by the pieces taken out of
/// `backup`: each run as its text there, in their order, each after the
/// blank lines that stood before it. Text that stood between runs stays
/// where the splice left it, after them. `None` when `current` does not
/// hold the entry as one piece, or `backup` holds none of the entries.
pub fn unsplice_toml(
    current: &str,
    current_entries: &[TomlEntry],
    backup: &str,
    backup_entries: &[TomlEntry],
    removed: &BTreeSet<String>,
    name: &str,
) -> Option<String> {
    unsplice_runs(
        current,
        current_entries,
        backup,
        backup_entries,
        removed,
        name,
        true,
    )
}

/// [`unsplice_toml`], with the blank lines that stood before each run
/// after the first put back before it when `blank_lines` is set. YAML
/// leaves them out (`unsplice_yaml`): there they came after the text
/// between the runs, and next to a block scalar that ends the run before,
/// YAML would take them into its value, or refuse a tab (the second fuzz
/// input of #718, ruling 8180661409).
fn unsplice_runs(
    current: &str,
    current_entries: &[TomlEntry],
    backup: &str,
    backup_entries: &[TomlEntry],
    removed: &BTreeSet<String>,
    name: &str,
    blank_lines: bool,
) -> Option<String> {
    let entry = current_entries.iter().find(|entry| entry.name == name)?;
    let [piece] = entry.pieces.as_slice() else {
        return None;
    };
    let bytes = backup.as_bytes();
    let mut text = String::new();
    for (n, run) in toml_runs(backup, backup_entries, removed)
        .into_iter()
        .enumerate()
    {
        if n > 0 && blank_lines {
            // The blank lines before the run: its white space, less the end
            // of the line before.
            let space = &backup[space_before(bytes, run.start)..run.start];
            text.push_str(space.find('\n').map_or("", |newline| &space[newline + 1..]));
        }
        text.push_str(&backup[run]);
    }
    if text.is_empty() {
        return None;
    }
    let ending = &current[piece.clone()];
    if !text.ends_with('\n') && ending.ends_with('\n') {
        text.push_str(if ending.ends_with("\r\n") {
            "\r\n"
        } else {
            "\n"
        });
    }
    splice_text(current, vec![(piece.clone(), text)])
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn keys(path: &[&str]) -> Vec<String> {
        path.iter().map(|key| (*key).to_owned()).collect()
    }

    /// 8151063400, point 2: a `//` or `/*` inside a string is not a
    /// comment.
    #[test]
    fn con_002_the_blanking_pass_leaves_comment_marks_inside_strings() {
        let text = "{\"url\": \"https://a.example/x\", \"glob\": \"src/*.ts\" /* c */}";
        let blanked = blank_jsonc(text).expect("blanked");
        assert_eq!(blanked.len(), text.len());
        let value: Value = serde_json::from_str(&blanked).expect("JSON");
        assert_eq!(value["url"], "https://a.example/x");
        assert_eq!(value["glob"], "src/*.ts");
        assert!(!blanked.contains("/* c */"), "{blanked}");
    }

    /// 8151063400, point 2: an escaped quote does not end a string, so what
    /// follows it inside the string is no comment and no trailing comma.
    #[test]
    fn con_002_the_blanking_pass_reads_an_escaped_quote_as_inside_the_string() {
        let text = "{\"a\": \"say \\\"// not a comment\\\", ]\", // a comment\n \"b\": [1,],}";
        let blanked = blank_jsonc(text).expect("blanked");
        let value: Value = serde_json::from_str(&blanked).expect("JSON");
        assert_eq!(value["a"], "say \"// not a comment\", ]");
        assert_eq!(value["b"], json!([1]));
        assert_eq!(
            blanked.matches('\n').count(),
            text.matches('\n').count(),
            "a line moved"
        );
    }

    #[test]
    fn con_002_the_blanking_pass_keeps_newlines_and_refuses_an_open_comment() {
        let text = "{/* one\ntwo */ \"a\": 1}";
        let blanked = blank_jsonc(text).expect("blanked");
        assert_eq!(blanked, "{      \n       \"a\": 1}");
        assert_eq!(blank_jsonc("{\"a\": 1 /* open"), None);
        assert_eq!(blank_jsonc("{\"a\": 1 /*/"), None);
        // Not trailing commas: they stay, and the parser refuses them.
        for text in ["[,]", "[1,,]", "{,}"] {
            let blanked = blank_jsonc(text).expect("blanked");
            assert!(serde_json::from_str::<Value>(&blanked).is_err(), "{text}");
        }
    }

    #[test]
    fn con_002_the_members_of_an_object_have_their_spans_and_commas() {
        let text = r#"{"s": {"a": {"x": "}"}, "b": 2 , "a": 3}}"#;
        let members = object_members(text, &keys(&["s"])).expect("members");
        let found: Vec<(&str, &str, Option<char>)> = members
            .iter()
            .map(|member| {
                (
                    member.key.as_str(),
                    &text[member.value.clone()],
                    member.comma.map(|at| text.as_bytes()[at] as char),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("a", r#"{"x": "}"}"#, Some(',')),
                ("b", "2", Some(',')),
                ("a", "3", None)
            ]
        );
        assert_eq!(object_members(text, &keys(&["s", "b"])), None);
    }

    const SERVERS: &str = "{\n  \"servers\": {\n    \"alpha\": {\"command\": \"a\"},\n    // kept\n    \"keep\": {\"command\": \"k\"},\n    \"beta\": {\"command\": \"b\"},\n    \"gamma\": {\"command\": \"g\"}\n  }\n}\n";

    fn section(removed: &[&str]) -> Vec<JsonSection> {
        vec![JsonSection {
            keys: keys(&["servers"]),
            removed: names(removed),
        }]
    }

    #[test]
    fn con_002_a_json_splice_keeps_the_kept_entries_and_the_text_between() {
        let blanked = blank_jsonc(SERVERS).expect("blanked");
        let entry = json!({"command": "/bin/callgate"});
        let spliced = splice_json(
            SERVERS,
            &blanked,
            &section(&["alpha", "beta", "gamma"]),
            "callgate",
            &entry,
        )
        .expect("spliced");
        assert_eq!(
            spliced.text,
            "{\n  \"servers\": {\n    \"callgate\": {\"command\":\"/bin/callgate\"},\n    // kept\n    \"keep\": {\"command\": \"k\"}\n  }\n}\n"
        );
        let value: Value =
            serde_json::from_str(&blank_jsonc(&spliced.text).expect("blanked")).expect("JSON");
        assert_eq!(
            value["servers"],
            json!({"callgate": entry, "keep": {"command": "k"}})
        );
    }

    /// `--undo` after other edits (8151063400, point 4): the entries come
    /// back in their order at the callgate entry's place; the text that
    /// stood between them stays where `init` left it, after them.
    #[test]
    fn con_002_a_json_unsplice_puts_the_runs_back_at_the_entry() {
        let original = "{\"servers\": {\n\t\"a\": 1,\n\t// between\n\t\"b\": 2\n}}";
        let blanked = blank_jsonc(original).expect("blanked");
        let sections = section(&["a", "b"]);
        let spliced =
            splice_json(original, &blanked, &sections, "callgate", &json!(0)).expect("spliced");
        assert_eq!(
            spliced.text,
            "{\"servers\": {\n\t\"callgate\": 0\n\t// between\n}}"
        );
        let edited = spliced.text.replace("// between", "// edited");
        let restored = unsplice_json(
            &edited,
            &blank_jsonc(&edited).expect("blanked"),
            original,
            &blanked,
            &sections,
            "callgate",
        )
        .expect("restored");
        assert_eq!(
            restored,
            "{\"servers\": {\n\t\"a\": 1,\n\t\"b\": 2\n\t// edited\n}}"
        );
    }

    #[test]
    fn con_002_a_kept_last_entry_loses_its_comma_and_jsonc_keeps_a_trailing_one() {
        let original = "{\"s\": {\"a\": 1, \"k\": 2, \"b\": 3,}}";
        let blanked = blank_jsonc(original).expect("blanked");
        let spliced = splice_json(
            original,
            &blanked,
            &[JsonSection {
                keys: keys(&["s"]),
                removed: names(&["a", "b"]),
            }],
            "c",
            &json!(0),
        )
        .expect("spliced");
        assert_eq!(spliced.text, "{\"s\": {\"c\": 0, \"k\": 2 ,}}");
        assert_eq!(
            splice_json(original, &blanked, &section(&["a"]), "c", &json!(0)),
            None
        );
    }

    const CODEX: &str = "model = \"o3\"\n\n[mcp_servers.a]\n# inside a\ncommand = \"a\" # its line\nargs = [\n  \"x\",\n]\n\n[mcp_servers.a.env]\nK = \"v\"\n\n# about b\n[mcp_servers.b]\ncommand = \"b\"\n\n[tui]\nx = 1\n";

    #[test]
    fn con_002_toml_entries_are_their_tables_through_their_last_value_line() {
        let entries = toml_entries(CODEX).expect("entries");
        let pieces: Vec<(&str, Vec<&str>)> = entries
            .iter()
            .map(|entry| {
                (
                    entry.name.as_str(),
                    entry
                        .pieces
                        .iter()
                        .map(|piece| &CODEX[piece.clone()])
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            pieces,
            [
                (
                    "a",
                    vec![
                        "[mcp_servers.a]\n# inside a\ncommand = \"a\" # its line\nargs = [\n  \"x\",\n]\n",
                        "[mcp_servers.a.env]\nK = \"v\"\n"
                    ]
                ),
                ("b", vec!["[mcp_servers.b]\ncommand = \"b\"\n"])
            ]
        );
    }

    #[test]
    fn con_002_toml_servers_not_written_as_tables_are_refused() {
        for (text, shape) in [
            (
                "mcp_servers = { a = { command = \"a\" } }\n",
                TomlShape::NotTables,
            ),
            ("mcp_servers.a.command = \"a\"\n", TomlShape::NotTables),
            (
                "[mcp_servers]\na = { command = \"a\" }\n",
                TomlShape::NotTables,
            ),
            ("[mcp_servers]\na.command = \"a\"\n", TomlShape::NotTables),
            (
                "[[mcp_servers]]\ncommand = \"a\"\n",
                TomlShape::ArrayOfTables,
            ),
            (
                "[[mcp_servers.a]]\ncommand = \"a\"\n",
                TomlShape::ArrayOfTables,
            ),
            ("[mcp_servers.a\ncommand = \"a\"\n", TomlShape::NotToml),
        ] {
            assert_eq!(toml_entries(text), Err(shape), "{text}");
        }
        // Keys elsewhere that hold the word are not the servers table.
        let entries =
            toml_entries("[profiles.p]\nmcp_servers.x.command = \"x\"\n[tools]\nmcp_servers = 1\n")
                .expect("entries");
        assert!(entries.is_empty(), "{entries:?}");
    }

    /// Found by `init_toml_spans` (second run): the scanner reads syntax
    /// only, so text that `toml` refuses, such as a string with no closing
    /// quote, was scanned, and a splice and its undo could read it another
    /// way. Text that is not TOML is not scanned.
    #[test]
    fn con_002_toml_text_that_toml_refuses_is_not_scanned() {
        for text in [
            "[mcp_servers.a]\ncommand = \"a\n[mcp_servers.b]\ncommand = \"b\"\n",
            "[mcp_servers.a]\ncommand = \"a\"\n[mcp_servers.a]\nargs = []\n",
            "[mcp_servers.a]\ncommand = \"a\"\ncommand = \"b\"\n",
            "[mcp_servers.a]\ncommand = \"\\q\"\n",
            "[mcp_servers.a]\ncommand = \"a\" # \u{7}\n",
        ] {
            assert_eq!(toml_entries(text), Err(TomlShape::NotToml), "{text:?}");
        }
    }

    /// Found by `init_toml_spans`: a lone carriage return is no line break
    /// in TOML, yet a table header after one was read as a header, sharing
    /// its line with what stood before it. The pieces of two entries then
    /// overlapped, and a splice would have cut into the other one. A header
    /// that does not start its line is refused; white space before it is
    /// not a reason.
    #[test]
    fn con_002_a_toml_table_header_that_does_not_start_its_line_is_refused() {
        for text in [
            "[mcp_servers.a]\r[mcp_servers.b]\ncommand = \"b\"\n",
            "[mcp_servers.a]\ncommand = \"a\"\r[mcp_servers.b]\ncommand = \"b\"\n",
            "[mcp_servers.a] # a\r[mcp_servers.b]\ncommand = \"b\"\n",
            "[mcp_servers.a]\ncommand = \"a\"\r[tui]\nx = 1\n",
        ] {
            assert_eq!(toml_entries(text), Err(TomlShape::NotToml), "{text:?}");
        }
        let entries = toml_entries(
            "  [mcp_servers.a]\ncommand = \"a\"\n\t[mcp_servers.b]\ncommand = \"b\"\n",
        )
        .expect("entries");
        assert_eq!(entries.len(), 2, "{entries:?}");
    }

    /// 8151063400, point 3: a sub-table that stands apart from its entry,
    /// with another table between, is a piece of that entry. Its spans are
    /// every piece, so it goes with the entry and comes back with it; the
    /// table between stays.
    #[test]
    fn con_002_a_toml_sub_table_apart_from_its_entry_goes_and_comes_back_with_it() {
        let original = "[mcp_servers.a]\ncommand = \"a\"\n\n[other]\nx = 1\n\n[mcp_servers.a.env]\nK = \"v\"\n";
        let entries = toml_entries(original).expect("entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].pieces.len(), 2);
        let removed = names(&["a"]);
        let entry = "[mcp_servers.callgate]\ncommand = \"c\"\n";
        let spliced = splice_toml(original, &entries, &removed, entry).expect("spliced");
        assert_eq!(spliced.text, format!("{entry}\n[other]\nx = 1\n\n"));
        let edited = spliced.text.replace("x = 1", "x = 2");
        let restored = unsplice_toml(
            &edited,
            &toml_entries(&edited).expect("entries"),
            original,
            &entries,
            &removed,
            "callgate",
        )
        .expect("restored");
        assert_eq!(
            restored,
            "[mcp_servers.a]\ncommand = \"a\"\n\n[mcp_servers.a.env]\nK = \"v\"\n\n[other]\nx = 2\n\n"
        );
    }

    #[test]
    fn con_002_a_toml_splice_keeps_a_comment_between_runs_and_crlf() {
        let entries = toml_entries(CODEX).expect("entries");
        let removed = names(&["a", "b"]);
        let entry = "[mcp_servers.callgate]\ncommand = \"c\"\n";
        let spliced = splice_toml(CODEX, &entries, &removed, entry).expect("spliced");
        assert_eq!(
            spliced.text,
            "model = \"o3\"\n\n[mcp_servers.callgate]\ncommand = \"c\"\n\n# about b\n\n[tui]\nx = 1\n"
        );
        let crlf = CODEX.replace('\n', "\r\n");
        let entries = toml_entries(&crlf).expect("entries");
        let spliced = splice_toml(&crlf, &entries, &removed, entry).expect("spliced");
        assert!(
            spliced
                .text
                .contains("[mcp_servers.callgate]\r\ncommand = \"c\"\r\n"),
            "{:?}",
            spliced.text
        );
        assert!(!spliced.text.replace("\r\n", "").contains('\n'));
    }

    /// A fuzz target's input, given in `parts`: its first byte is the
    /// target's choice byte, and the rest the text it scans.
    fn fuzz_input_text(parts: &[&[u8]], length: usize) -> String {
        let data = parts.concat();
        assert_eq!(data.len(), length);
        let (_choice, rest) = data.split_first().expect("a choice byte");
        String::from_utf8(rest.to_vec()).expect("UTF-8")
    }

    /// The input `init_toml_spans` crashed on first ("two pieces overlap"),
    /// byte for byte: a lone carriage return before a table header. It is
    /// not TOML, so it is not scanned.
    #[test]
    fn con_002_the_fuzz_input_where_two_pieces_overlapped_is_not_scanned() {
        const INPUT: &[&[u8]] = &[
            b"\x02#\r\n[mcp_servers.ca_servers.clleagao]\r\n[mcp_sergervllate]",
            b"#\r\n[mcp_servers.clleagao]\r\n[mcp_servers.clleagao]\r\n[mcp_se",
            b"rvers.caervers.cagate]#\r\r[mcp_servers.clleagao]\r\n[mcp_serger",
            b"vllate]#\r\n[mcp_servers.clleagao]\r\n[mcp_servers.callgllgoae]",
            b"\r\ntcmmand = \"\r\noctcmmand =y\"\r\n",
        ];
        let text = fuzz_input_text(INPUT, 264);
        assert_eq!(toml_entries(&text), Err(TomlShape::NotToml));
    }

    /// The input `init_toml_spans` crashed on second ("undo did not give
    /// the entries back"), byte for byte: strings with no closing quote. It
    /// is not TOML, so it is not scanned.
    #[test]
    fn con_002_the_fuzz_input_where_undo_lost_the_entries_is_not_scanned() {
        const INPUT: &[&[u8]] = &[
            b"\x01[mcp_servers.a]\n \n\r\n[pmse_rcvers.callgate]\r\nocmmcomman",
            b"d = \"ntcomm[mcp_servers\n[mcp_servers.callgate]\r\nocmmcommand ",
            b"= \"ntcomm[mcp_servers.a]\n \n\r\n[mcp_servers.callgatecp_server",
            b"s.a]\n \n\r\n[mcp_servers.callgate]\r\nocmmcommand = \"\n\r\n[mc",
            b"p_servers.callgate]\r\nocmmcommand = \"ntcomm[mcp_servers\n[mcp_",
            b"semcp_servers.a]\n \n\r\n[mcp_serverservers.callgate]\r\nocmmcom",
            b"mand = \"ntcomm[mcp_servers.a]\n \n\r\n[mcp_servers.callgatecp_s",
            b"ervers.a]\n \n\r\n[mcp_servers.callgate]\r\nocmmcommand = \"\n\r",
            b"\n[mcp_servers.callgate]\r\nocmmcommand =\"\"\"tcomm[mcp_servers",
            b"\n[mcp_semcp_servers.a]\n \n\r\n[mcp_servers.callgate]\r\nocmmco",
            b"mmand = \"ntcomman#\x0e.a]\n \n\r\n[mcp_servers.cs.cal!lgate]\r",
            b"\nocmmcommand = \"ntcomman#\x0e.a]\n \n\r\n[mcp_servers.callgate",
            b"]\r\nocmmcommand = \"ntcomman#\x0e",
        ];
        let text = fuzz_input_text(INPUT, 712);
        assert_eq!(toml_entries(&text), Err(TomlShape::NotToml));
    }
}
