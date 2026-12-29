//! goose's `config.yaml` (CON-002, #17): its extensions as entries with
//! their spans and values, a hash of everything else, and the edits.
//!
//! The file is read from `saphyr-parser`'s events, and the values are built
//! here, iteratively, to a bounded depth, so nothing is folded or resolved
//! out of sight: a repeated key is seen, and so are anchors, aliases and
//! tags. The parser keeps its own state on an explicit stack
//! (`Parser::states`, pushed by `push_state`; `next_event` does not
//! recurse), counts flow nesting in a `u8` it refuses to overflow
//! ("recursion limit exceeded"), and bounds block nesting at
//! `ParseOptions::DEFAULT_MAX_BLOCK_DEPTH` (256). This reader refuses
//! nesting past [`MAX_DEPTH`] first, so no deep file reaches either bound.
//!
//! goose reads its file with `serde_yaml` 0.9, which follows aliases as it
//! reads, and loads nothing from a file whose aliases expand too far. A file
//! with an alias anywhere is refused (8166307938), so no alias is ever
//! followed here. An anchor with no alias to it changes nothing, and is left
//! alone outside `extensions`.
//!
//! Plain scalars in an entry resolve as `serde_yaml` resolves them (its
//! `visit_untagged_scalar`), so a field reads as goose reads it: `no` and
//! `off` are strings, `010` is a string, `0x10` is 16.
//!
//! An entry is the lines from its key's line through the line its last
//! value ends on (8112692341, note 3), found by lines and indentation and
//! checked against the parser's marks. A shape whose lines cannot be shown
//! to hold exactly one entry each is refused (8109468138, point 1;
//! 8112692341): `extensions` in flow style with entries, or with an anchor
//! or a tag; an entry that is not a block mapping; an anchor or tag inside
//! an entry; a key in `extensions` that is not text; a repeated key; more
//! than one document; and a line of an entry not indented deeper than its
//! key.
//!
//! Client files are untrusted input. Every function here takes any text
//! without panicking, in time linear in its length, and the fuzz target
//! `init_yaml_spans` checks the edits.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::ops::Range;

use saphyr_parser::{Event, Parser, ScalarStyle, Span, Tag};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

use super::{Splice, TomlEntry, splice_text, splice_toml, toml_runs, unsplice_runs};

/// The key goose keeps its extensions under.
pub const YAML_SERVERS: &str = "extensions";

/// The deepest nesting of collections read: below `serde_yaml`'s own 128,
/// and far below the parser's bounds.
pub const MAX_DEPTH: usize = 80;

/// One extension of goose's file: its id, its lines, and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlEntry {
    pub name: String,
    /// From the start of its key's line through the newline after the line
    /// its last value ends on (or the end of the text).
    pub span: Range<usize>,
    /// Its value as JSON: a mapping. Integers and floats `serde_json`
    /// cannot hold (past `u64` and `i64`, infinities, NaN) are numbers near
    /// them, read only as numbers.
    pub value: Value,
}

// TRU-003 (I6): the YAML scanner reads goose's `config.yaml`, which callgate
// did not write, and `init` edits that file by its spans, so it has a fuzz
// target (`init_yaml_spans`).
impl callgate_proto::UntrustedParser for YamlEntry {}

/// goose's file, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlFile {
    /// The entries under `extensions`, in file order.
    pub entries: Vec<YamlEntry>,
    /// SHA-256 of everything but the value of `extensions`, by what it
    /// reads as: equal for two files exactly when the rest of each reads
    /// the same.
    pub outside: Vec<u8>,
    /// The column of the entries' keys, when there are entries.
    pub indent: usize,
}

/// Why goose's file cannot be read, or its entries cannot be found by
/// their lines. No variant holds a value of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YamlShape {
    /// The text is not YAML: the line and column (from 1) the parser
    /// stopped at.
    NotYaml { line: usize, column: usize },
    /// More than one YAML document.
    Documents,
    /// The root is not a mapping.
    RootNotMapping,
    /// `extensions` is a list, or a scalar other than null.
    ServersNotMapping,
    /// `extensions` is a flow mapping with entries.
    FlowServers,
    /// An anchor on or inside `extensions`.
    Anchor,
    /// An alias, on this line (from 1).
    Alias { line: usize },
    /// A tag on or inside `extensions`.
    Tag,
    /// The entry with this id is not a block mapping.
    NotBlockEntry(String),
    /// A key that is a list or a mapping.
    ComplexKey,
    /// A key in `extensions` that is not text: null, a boolean or a
    /// number.
    KeyNotText,
    /// A key given twice in one mapping, on this line (from 1).
    RepeatedKey { line: usize },
    /// Collections nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// The entry with this id has a line not indented deeper than its key,
    /// or its key does not start its line, or the entries' keys stand at
    /// different columns, or its lines hold a carriage return alone: its
    /// lines cannot be shown to be its own.
    Lines(String),
    /// A character that ends a line in YAML 1.1, which goose reads, and
    /// not in YAML 1.2, which this reader reads: U+0085, U+2028 or U+2029,
    /// the first one in the text and its line (from 1, counting line feeds).
    LineBreak { line: usize, mark: char },
}

/// goose's file `text`, read for editing.
pub fn yaml_file(text: &str) -> Result<YamlFile, YamlShape> {
    no_yaml_1_1_line_break(text)?;
    let read = read_events(text, Mode::Edit)?;
    let mut offsets = Offsets::new(text);
    let bytes = text.as_bytes();
    let mut entries = Vec::with_capacity(read.entries.len());
    let mut indent = None;
    let mut lines_before = Lines::default();
    for raw in read.entries {
        let lines = || YamlShape::Lines(raw.name.clone());
        let key = offsets.byte(raw.key.index).ok_or_else(lines)?;
        let start = line_start(text, key);
        // The key starts its line, after spaces only, at the column and on
        // the line the parser gives, and every key at one column.
        let column = key - start;
        if !bytes[start..key].iter().all(|byte| *byte == b' ')
            || column != raw.key.column
            || lines_before.number(text, start) != Some(raw.key.line)
            || column <= read.outer
            || indent.is_some_and(|indent| indent != column)
        {
            return Err(lines());
        }
        indent = Some(column);
        let mut end = offsets.byte(raw.end).ok_or_else(lines)?;
        // A block scalar (`|`, `>`) ends, as the parser marks it, after the
        // indentation of the line that follows it, which may be the next
        // entry's key: back over those spaces to the line feed before them
        // (found by `init_yaml_spans`).
        while end > key && bytes[end - 1] == b' ' {
            end -= 1;
        }
        if end <= key {
            return Err(lines());
        }
        let span = start..line_end(text, end - 1);
        // A carriage return alone is a line break to YAML but not to the
        // line feeds the span is found by: past one, the span could take in
        // what follows the entry (found by `init_yaml_spans`). CR LF is one
        // line break both ways.
        let lone_cr = bytes[span.clone()]
            .iter()
            .enumerate()
            .any(|(at, byte)| *byte == b'\r' && bytes.get(span.start + at + 1) != Some(&b'\n'));
        if lone_cr {
            return Err(lines());
        }
        // Every line after the key's that holds more than a comment is
        // indented deeper than the key.
        let mut at = line_end(text, key);
        while at < span.end {
            let next = line_end(text, at);
            let line = &bytes[at..next];
            let spaces = line.iter().take_while(|byte| **byte == b' ').count();
            let rest = &line[spaces..];
            let blank = rest
                .iter()
                .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
            if !blank && rest.first() != Some(&b'#') && spaces <= column {
                return Err(lines());
            }
            at = next;
        }
        if entries
            .last()
            .is_some_and(|before: &YamlEntry| before.span.end > span.start)
        {
            return Err(lines());
        }
        entries.push(YamlEntry {
            name: raw.name,
            span,
            value: raw.value,
        });
    }
    Ok(YamlFile {
        entries,
        outside: read.outside,
        indent: indent.unwrap_or(0),
    })
}

/// The ids of the extensions in goose's file `text`, written in any shape
/// (flow style, anchors and tags included), for a file only counted: one
/// of goose's other layers. A key that is not text is not an id; goose
/// skips it too. A file with an alias is not read.
pub fn yaml_servers(text: &str) -> Result<Vec<String>, YamlShape> {
    no_yaml_1_1_line_break(text)?;
    read_events(text, Mode::Names).map(|read| read.names)
}

/// goose reads YAML 1.1, where U+0085, U+2028 and U+2029 end a line, and
/// this reader YAML 1.2, where they do not: with one in the text, the two
/// disagree on where a line, a comment or an entry ends. So both readers
/// refuse such a text, naming the first one and its line (the architect's
/// read of #718, item 5, and its delta read 8174381135, point 1).
fn no_yaml_1_1_line_break(text: &str) -> Result<(), YamlShape> {
    match text
        .char_indices()
        .find(|(_, c)| matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}'))
    {
        Some((at, mark)) => {
            let line = text.as_bytes()[..at]
                .iter()
                .filter(|byte| **byte == b'\n')
                .count()
                + 1;
            Err(YamlShape::LineBreak { line, mark })
        }
        None => Ok(()),
    }
}

/// How a file is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// For editing: entries are block mappings, with their values and
    /// marks.
    Edit,
    /// For counting: the ids alone.
    Names,
}

/// Where an entry's key stands, as the parser gives it.
#[derive(Clone, Copy)]
struct Mark {
    /// Char index.
    index: usize,
    /// From 1.
    line: usize,
    /// From 0, in chars.
    column: usize,
}

/// An entry as the events give it, before the line checks.
struct RawEntry {
    name: String,
    key: Mark,
    /// The char index just past its last value.
    end: usize,
    value: Value,
}

struct Read {
    entries: Vec<RawEntry>,
    names: Vec<String>,
    outside: Vec<u8>,
    /// The column of the `extensions` key.
    outer: usize,
}

/// What a collection being read is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Zone {
    /// The document's root mapping.
    Root,
    /// Anything under the root but `extensions`' value: hashed.
    Outside,
    /// `extensions`, a block mapping (or, counting, any mapping).
    Servers,
    /// `extensions` as a flow mapping, when editing: allowed only empty.
    FlowServers,
    /// An entry, or anything inside one: built as JSON.
    Entry,
    /// Inside an entry of a file only counted: passed over.
    Skipped,
}

/// A collection's items so far.
enum Items {
    Seq(Vec<Value>),
    Map {
        /// Built when the zone is [`Zone::Entry`].
        built: Map<String, Value>,
        /// Every key read, as its kind and value.
        seen: HashSet<String>,
        /// The key read, waiting for its value.
        key: Option<Key>,
    },
}

/// A key read, waiting for its value.
struct Key {
    /// Its text, for text keys; its kind and value otherwise.
    text: String,
    /// Whether it is the root's `extensions` key.
    servers: bool,
    /// For an entry's key: where it stands.
    mark: Option<Mark>,
}

struct Frame {
    zone: Zone,
    items: Items,
}

/// A node just read, to put in its place.
enum Node {
    /// A scalar: its JSON value (entries only), whether it is text, and
    /// its kind and value as one string (for keys and the hash).
    Scalar {
        value: Value,
        text: Option<String>,
        token: String,
    },
    /// A collection just closed: its JSON value (entries only).
    Collection(Value),
}

/// The hash of everything outside `extensions`' value.
struct Outside(Sha256);

impl Outside {
    fn token(&mut self, token: &str) {
        self.0.update(token.as_bytes());
        self.0.update(b"\n");
    }
}

fn read_events(text: &str, mode: Mode) -> Result<Read, YamlShape> {
    let mut parser = Parser::new_from_str(text);
    let mut offsets = Offsets::new(text);
    let mut documents = 0usize;
    let mut stack: Vec<Frame> = Vec::new();
    let mut read = Read {
        entries: Vec::new(),
        names: Vec::new(),
        outside: Vec::new(),
        outer: 0,
    };
    let mut outside = Outside(Sha256::new());
    // The end of the last event with a span, as a char index.
    let mut last_end = 0usize;
    while let Some(next) = parser.next_event() {
        let (event, span) = next.map_err(|error| YamlShape::NotYaml {
            line: error.marker().line(),
            column: error.marker().col() + 1,
        })?;
        // An empty value (`k:` or `-` with nothing after it) is a scalar
        // with an empty span, marked on its own line, so its line is its
        // entry's too. The other empty spans, the ends of collections and
        // documents, are marked at the next token, which can be on the
        // next entry's line (the fuzz run of #718, ruling 8180033813).
        if !span.is_empty() || matches!(event, Event::Scalar(..)) {
            last_end = last_end.max(span.end.index());
        }
        let place = Place::of(&stack);
        let named = |shape: YamlShape| match shape {
            YamlShape::NotBlockEntry(_) => YamlShape::NotBlockEntry(pending_key(&stack)),
            other => other,
        };
        let mapping = matches!(event, Event::MappingStart(..));
        let node = match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => continue,
            Event::DocumentStart(_) => {
                documents += 1;
                if documents > 1 {
                    return Err(YamlShape::Documents);
                }
                continue;
            }
            Event::Alias(_) => {
                return Err(YamlShape::Alias {
                    line: span.start.line(),
                });
            }
            Event::Scalar(value, style, anchor, tag) => {
                scalar(&value, style, anchor, tag.as_deref(), place, mode).map_err(named)?
            }
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(YamlShape::TooDeep);
                }
                let flow = matches!(
                    offsets
                        .byte(span.start.index())
                        .and_then(|at| text.get(at..))
                        .and_then(|rest| rest.chars().next()),
                    Some('{' | '[')
                );
                let zone = start_zone(place, mapping, flow, anchor, tag.as_deref(), mode)
                    .map_err(named)?;
                if matches!(zone, Zone::Root | Zone::Outside) {
                    let mut token = String::from(if mapping { "{" } else { "[" });
                    decorate(&mut token, anchor, tag.as_deref());
                    outside.token(&token);
                } else if place.servers_value() {
                    outside.token("E");
                }
                stack.push(Frame {
                    zone,
                    items: if mapping {
                        Items::Map {
                            built: Map::new(),
                            seen: HashSet::new(),
                            key: None,
                        }
                    } else {
                        Items::Seq(Vec::new())
                    },
                });
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let frame = stack
                    .pop()
                    .ok_or(YamlShape::NotYaml { line: 1, column: 1 })?;
                let value = match frame.items {
                    Items::Seq(items) => Value::Array(items),
                    Items::Map { built, key, .. } => {
                        if key.is_some() {
                            return Err(YamlShape::NotYaml { line: 1, column: 1 });
                        }
                        Value::Object(built)
                    }
                };
                match frame.zone {
                    Zone::Root | Zone::Outside => {
                        outside.token(if matches!(value, Value::Array(_)) {
                            "]"
                        } else {
                            "}"
                        });
                    }
                    _ => {}
                }
                // An entry closes: where its lines end.
                if frame.zone == Zone::Entry
                    && let Some(Frame {
                        zone: Zone::Servers,
                        items: Items::Map { key: Some(key), .. },
                    }) = stack.last()
                    && let Some(mark) = key.mark
                {
                    read.entries.push(RawEntry {
                        name: key.text.clone(),
                        key: mark,
                        end: last_end,
                        value: value.clone(),
                    });
                }
                Node::Collection(if frame.zone == Zone::Entry {
                    value
                } else {
                    Value::Null
                })
            }
        };
        // A key of the root: `extensions`, with its column.
        if let (
            Place::Key(Zone::Root),
            Node::Scalar {
                text: Some(key), ..
            },
        ) = (place, &node)
            && key == YAML_SERVERS
        {
            read.outer = span.start.col();
        }
        if let (Place::Value(Zone::Root, true), Node::Scalar { .. }) = (place, &node) {
            outside.token("E");
        } else if let (
            Place::Key(Zone::Root | Zone::Outside)
            | Place::Value(Zone::Root | Zone::Outside, false)
            | Place::Item(Zone::Root | Zone::Outside),
            Node::Scalar { token, .. },
        ) = (place, &node)
        {
            outside.token(token);
        }
        let key_mark = Mark {
            index: span.start.index(),
            line: span.start.line(),
            column: span.start.col(),
        };
        match stack.last_mut() {
            None => {
                // The root: a mapping (a frame, closed above), or null.
                if let Node::Scalar { value, .. } = &node
                    && !value.is_null()
                {
                    return Err(YamlShape::RootNotMapping);
                }
            }
            Some(frame) => put(frame, node, key_mark, span, &mut read.names)?,
        }
    }
    read.outside = outside.0.finalize().to_vec();
    Ok(read)
}

/// The key waiting for its value in the innermost mapping: an entry's id
/// when an entry's value starts.
fn pending_key(stack: &[Frame]) -> String {
    match stack.last() {
        Some(Frame {
            items: Items::Map { key: Some(key), .. },
            ..
        }) => key.text.clone(),
        _ => String::new(),
    }
}

/// Where the node starting now goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The document's root.
    Document,
    /// A key of a mapping in this zone.
    Key(Zone),
    /// A value of a mapping in this zone; `true` for the root's
    /// `extensions`.
    Value(Zone, bool),
    /// An item of a list in this zone.
    Item(Zone),
}

impl Place {
    fn of(stack: &[Frame]) -> Place {
        match stack.last() {
            None => Place::Document,
            Some(Frame {
                zone,
                items: Items::Seq(_),
            }) => Place::Item(*zone),
            Some(Frame {
                zone,
                items: Items::Map { key: None, .. },
            }) => Place::Key(*zone),
            Some(Frame {
                zone,
                items: Items::Map { key: Some(key), .. },
            }) => Place::Value(*zone, key.servers),
        }
    }

    fn servers_value(self) -> bool {
        self == Place::Value(Zone::Root, true)
    }
}

/// The zone of a collection starting at `place`, or why it is refused.
fn start_zone(
    place: Place,
    mapping: bool,
    flow: bool,
    anchor: usize,
    tag: Option<&Tag>,
    mode: Mode,
) -> Result<Zone, YamlShape> {
    let plain = || -> Result<(), YamlShape> {
        if anchor != 0 {
            return Err(YamlShape::Anchor);
        }
        if tag.is_some() {
            return Err(YamlShape::Tag);
        }
        Ok(())
    };
    match place {
        Place::Key(_) => Err(YamlShape::ComplexKey),
        Place::Document => {
            if mapping {
                Ok(Zone::Root)
            } else {
                Err(YamlShape::RootNotMapping)
            }
        }
        Place::Value(Zone::Root, true) => {
            if mode == Mode::Edit {
                plain()?;
            }
            match (mapping, flow, mode) {
                (false, _, _) => Err(YamlShape::ServersNotMapping),
                (true, true, Mode::Edit) => Ok(Zone::FlowServers),
                (true, _, _) => Ok(Zone::Servers),
            }
        }
        Place::Value(Zone::Root | Zone::Outside, _) | Place::Item(Zone::Root | Zone::Outside) => {
            Ok(Zone::Outside)
        }
        Place::Value(Zone::Servers, _) => match mode {
            Mode::Names => Ok(Zone::Skipped),
            Mode::Edit => {
                plain()?;
                if mapping && !flow {
                    Ok(Zone::Entry)
                } else {
                    Err(YamlShape::NotBlockEntry(String::new()))
                }
            }
        },
        Place::Value(Zone::FlowServers, _) | Place::Item(Zone::FlowServers | Zone::Servers) => {
            Err(YamlShape::FlowServers)
        }
        Place::Value(Zone::Entry, _) | Place::Item(Zone::Entry) => {
            plain()?;
            Ok(Zone::Entry)
        }
        Place::Value(Zone::Skipped, _) | Place::Item(Zone::Skipped) => Ok(Zone::Skipped),
    }
}

/// A scalar at `place`, or why it is refused.
fn scalar(
    value: &str,
    style: ScalarStyle,
    anchor: usize,
    tag: Option<&Tag>,
    place: Place,
    mode: Mode,
) -> Result<Node, YamlShape> {
    let in_servers = match place {
        Place::Value(Zone::Root, true)
        | Place::Key(Zone::Servers | Zone::FlowServers | Zone::Entry)
        | Place::Value(Zone::Servers | Zone::FlowServers | Zone::Entry, _)
        | Place::Item(Zone::Servers | Zone::FlowServers | Zone::Entry) => mode == Mode::Edit,
        _ => false,
    };
    if in_servers {
        if anchor != 0 {
            return Err(YamlShape::Anchor);
        }
        if tag.is_some() {
            return Err(YamlShape::Tag);
        }
    }
    let plain = style == ScalarStyle::Plain && tag.is_none();
    let json = if plain {
        plain_json(value)
    } else {
        Value::String(value.to_owned())
    };
    let text = match &json {
        Value::String(text) if tag.is_none() => Some(text.clone()),
        _ => None,
    };
    let mut token = match (&json, tag) {
        (_, Some(tag)) => format!(
            "t{}{}{}",
            Value::String(format!("{}{}", tag.handle, tag.suffix)),
            style_char(style),
            Value::String(value.to_owned())
        ),
        (Value::String(text), None) => format!("s{}", Value::String(text.clone())),
        (other, None) => format!("v{other}"),
    };
    decorate(&mut token, anchor, None);
    match place {
        // `extensions`' own value: null holds no servers.
        Place::Value(Zone::Root, true) if !json.is_null() => Err(YamlShape::ServersNotMapping),
        Place::Value(Zone::Servers, _) if mode == Mode::Edit => {
            Err(YamlShape::NotBlockEntry(String::new()))
        }
        Place::Key(Zone::FlowServers) | Place::Item(Zone::FlowServers | Zone::Servers) => {
            Err(YamlShape::FlowServers)
        }
        Place::Key(Zone::Servers | Zone::Entry) if text.is_none() && mode == Mode::Edit => {
            Err(YamlShape::KeyNotText)
        }
        _ => Ok(Node::Scalar {
            value: json,
            text,
            token,
        }),
    }
}

/// `token` with an anchor and a tag, when there are.
fn decorate(token: &mut String, anchor: usize, tag: Option<&Tag>) {
    if anchor != 0 {
        let _ = write!(token, "&{anchor}");
    }
    if let Some(tag) = tag {
        let _ = write!(
            token,
            "!{}",
            Value::String(format!("{}{}", tag.handle, tag.suffix))
        );
    }
}

fn style_char(style: ScalarStyle) -> char {
    match style {
        ScalarStyle::Plain => 'p',
        ScalarStyle::SingleQuoted => '\'',
        ScalarStyle::DoubleQuoted => '"',
        ScalarStyle::Literal => '|',
        ScalarStyle::Folded => '>',
    }
}

/// Puts `node` in `frame`: an item of a list, or a key or a value of a
/// mapping. `mark` is where the node started; `names` gathers the ids of a
/// file only counted.
fn put(
    frame: &mut Frame,
    node: Node,
    mark: Mark,
    span: Span,
    names: &mut Vec<String>,
) -> Result<(), YamlShape> {
    let zone = frame.zone;
    match &mut frame.items {
        Items::Seq(items) => {
            if zone == Zone::Entry {
                items.push(node_value(node));
            }
        }
        Items::Map { built, seen, key } => match key.take() {
            None => {
                let Node::Scalar { text, token, .. } = node else {
                    return Err(YamlShape::ComplexKey);
                };
                if !seen.insert(token) {
                    return Err(YamlShape::RepeatedKey {
                        line: span.start.line(),
                    });
                }
                if zone == Zone::Servers
                    && let Some(name) = &text
                {
                    names.push(name.clone());
                }
                *key = Some(Key {
                    servers: zone == Zone::Root && text.as_deref() == Some(YAML_SERVERS),
                    mark: (zone == Zone::Servers).then_some(mark),
                    text: text.unwrap_or_default(),
                });
            }
            Some(key) => {
                if zone == Zone::Entry {
                    built.insert(key.text, node_value(node));
                }
            }
        },
    }
    Ok(())
}

fn node_value(node: Node) -> Value {
    match node {
        Node::Scalar { value, .. } | Node::Collection(value) => value,
    }
}

/// A plain scalar as `serde_yaml` 0.9 reads it into a value
/// (`visit_untagged_scalar`): null, a boolean, an integer, a float, else a
/// string.
fn plain_json(text: &str) -> Value {
    if text.is_empty() || matches!(text, "null" | "Null" | "NULL" | "~") {
        return Value::Null;
    }
    match text {
        "true" | "True" | "TRUE" => return Value::Bool(true),
        "false" | "False" | "FALSE" => return Value::Bool(false),
        _ => {}
    }
    if let Some(int) = parse_unsigned_int(text, u64::from_str_radix) {
        return Value::from(int);
    }
    if let Some(int) = parse_negative_int(text, i64::from_str_radix) {
        return Value::from(int);
    }
    if let Some(int) = parse_unsigned_int(text, u128::from_str_radix) {
        return number(int as f64);
    }
    if let Some(int) = parse_negative_int(text, i128::from_str_radix) {
        return number(int as f64);
    }
    if !digits_but_not_number(text)
        && let Some(float) = parse_f64(text)
    {
        return number(float);
    }
    Value::String(text.to_owned())
}

/// `float` as a JSON number; an infinity as the largest finite number of
/// its sign, NaN as zero: still a number, which is all `init` reads of it.
fn number(float: f64) -> Value {
    let finite = if float.is_nan() {
        0.0
    } else {
        float.clamp(f64::MIN, f64::MAX)
    };
    Number::from_f64(finite).map_or(Value::Null, Value::Number)
}

type Radix<T> = fn(&str, u32) -> Result<T, std::num::ParseIntError>;

/// `serde_yaml`'s `parse_unsigned_int`.
fn parse_unsigned_int<T>(scalar: &str, from_str_radix: Radix<T>) -> Option<T> {
    let unpositive = scalar.strip_prefix('+').unwrap_or(scalar);
    for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(rest) = unpositive.strip_prefix(prefix) {
            if rest.starts_with(['+', '-']) {
                return None;
            }
            if let Ok(int) = from_str_radix(rest, radix) {
                return Some(int);
            }
        }
    }
    if unpositive.starts_with(['+', '-']) || digits_but_not_number(scalar) {
        return None;
    }
    from_str_radix(unpositive, 10).ok()
}

/// `serde_yaml`'s `parse_negative_int`.
fn parse_negative_int<T>(scalar: &str, from_str_radix: Radix<T>) -> Option<T> {
    for (prefix, radix) in [("-0x", 16), ("-0o", 8), ("-0b", 2)] {
        if let Some(rest) = scalar.strip_prefix(prefix)
            && let Ok(int) = from_str_radix(&format!("-{rest}"), radix)
        {
            return Some(int);
        }
    }
    if digits_but_not_number(scalar) {
        return None;
    }
    from_str_radix(scalar, 10).ok()
}

/// `serde_yaml`'s `parse_f64`.
fn parse_f64(scalar: &str) -> Option<f64> {
    let unpositive = match scalar.strip_prefix('+') {
        Some(rest) if rest.starts_with(['+', '-']) => return None,
        Some(rest) => rest,
        None => scalar,
    };
    if matches!(unpositive, ".inf" | ".Inf" | ".INF") {
        return Some(f64::INFINITY);
    }
    if matches!(scalar, "-.inf" | "-.Inf" | "-.INF") {
        return Some(f64::NEG_INFINITY);
    }
    if matches!(scalar, ".nan" | ".NaN" | ".NAN") {
        return Some(f64::NAN);
    }
    unpositive
        .parse::<f64>()
        .ok()
        .filter(|float| float.is_finite())
}

/// `serde_yaml`'s `digits_but_not_number`: a leading zero followed by
/// digits is a string (YAML 1.2).
fn digits_but_not_number(scalar: &str) -> bool {
    let scalar = scalar.strip_prefix(['-', '+']).unwrap_or(scalar);
    scalar.len() > 1 && scalar.starts_with('0') && scalar[1..].bytes().all(|b| b.is_ascii_digit())
}

/// `text` as a YAML double-quoted scalar: `\` and `"` escaped, and every
/// control character, line separator and byte order mark as an escape, so
/// it reads back as exactly `text` (8114147416, case 13).
pub fn yaml_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\u{85}' => out.push_str("\\N"),
            '\u{2028}' => out.push_str("\\L"),
            '\u{2029}' => out.push_str("\\P"),
            c if c.is_control() || c == '\u{feff}' => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The entry `init` puts in goose's file: `name` at column `indent`, its
/// fields `step` deeper, every string double-quoted by [`yaml_string`]. The
/// fields are those goose's `stdio` extension cannot default (8113436632),
/// and `name`, so goose writes it back under the same key.
pub fn yaml_entry(indent: usize, step: usize, name: &str, cmd: &str, args: &[String]) -> String {
    let key = " ".repeat(indent);
    let field = " ".repeat(indent + step.max(1));
    let args: Vec<String> = args.iter().map(|arg| yaml_string(arg)).collect();
    format!(
        "{key}{name}:\n{field}name: {name}\n{field}type: stdio\n{field}enabled: true\n\
         {field}cmd: {}\n{field}args: [{}]\n",
        yaml_string(cmd),
        args.join(", ")
    )
}

/// How much deeper than its key the first field of the first entry named
/// in `names` stands, or 2 when none is found: the step `init`'s entry
/// takes.
pub fn yaml_step(text: &str, file: &YamlFile, names: &BTreeSet<String>) -> usize {
    let Some(entry) = file
        .entries
        .iter()
        .find(|entry| names.contains(&entry.name))
    else {
        return 2;
    };
    let lines = text
        .get(entry.span.clone())
        .unwrap_or_default()
        .split('\n')
        .skip(1);
    for line in lines {
        let rest = line.trim_start_matches(' ');
        if rest.trim().is_empty() || rest.starts_with('#') {
            continue;
        }
        let spaces = line.len() - rest.len();
        return spaces.saturating_sub(file.indent).max(1);
    }
    2
}

fn as_toml(entries: &[YamlEntry]) -> Vec<TomlEntry> {
    entries
        .iter()
        .map(|entry| TomlEntry {
            name: entry.name.clone(),
            pieces: vec![entry.span.clone()],
        })
        .collect()
}

/// `text` with the `removed` entries taken out and `entry` (whole lines,
/// ending with a newline) in the place of the first of them, as for TOML:
/// the white space inside a run goes with it, every other byte stays, and
/// the entry's newlines are the file's. `None` when none of them goes.
pub fn splice_yaml(
    text: &str,
    entries: &[YamlEntry],
    removed: &BTreeSet<String>,
    entry: &str,
) -> Option<Splice> {
    splice_toml(text, &as_toml(entries), removed, entry)
}

/// `current`, in which an earlier [`splice_yaml`] of `backup` put the entry
/// `name`, with that entry put back as the entries taken out of `backup`.
/// When the text that stood between their runs in `backup` stands in
/// `current` right after the entry, byte for byte and in order, the entry
/// and that text are replaced by `backup`'s stretch from the first run's
/// start to the last run's end, so each entry and each comment is back in
/// its own place, and undo of a splice nothing changed since gives `backup`
/// back byte for byte (ruling 8182336724 on #718). Otherwise the runs go
/// back next to each other at the entry's place, as for TOML but without
/// the blank lines that stood between them, and the text between stays
/// where it is now, after them: a block scalar that ends a run could read
/// those lines into its value (the second fuzz input of #718, ruling
/// 8180661409), and the caller's check refuses a text that reads otherwise.
/// `None` when `current` does not hold the entry, or `backup` holds none of
/// the entries.
pub fn unsplice_yaml(
    current: &str,
    current_entries: &[YamlEntry],
    backup: &str,
    backup_entries: &[YamlEntry],
    removed: &BTreeSet<String>,
    name: &str,
) -> Option<String> {
    let backup_toml = as_toml(backup_entries);
    let runs = toml_runs(backup, &backup_toml, removed);
    let entry = current_entries.iter().find(|entry| entry.name == name)?;
    if let (Some(first), Some(last)) = (runs.first(), runs.last()) {
        let between: String = runs
            .windows(2)
            .map(|pair| &backup[pair[0].end..pair[1].start])
            .collect();
        let end = entry.span.end + between.len();
        if current[entry.span.end..].starts_with(&between) {
            let mut stretch = backup[first.start..last.end].to_owned();
            // A last entry that ends `backup` with no line feed, before text
            // added after the entry since: a line feed keeps that text on a
            // line of its own, as the runs' path does.
            if !stretch.ends_with('\n') && end < current.len() {
                stretch.push_str(if current[..end].ends_with("\r\n") {
                    "\r\n"
                } else {
                    "\n"
                });
            }
            return splice_text(current, vec![(entry.span.start..end, stretch)]);
        }
    }
    unsplice_runs(
        current,
        &as_toml(current_entries),
        backup,
        &backup_toml,
        removed,
        name,
        false,
    )
}

/// The byte offsets of char indexes, in time linear in the text when they
/// are asked for in order.
struct Offsets<'a> {
    text: &'a str,
    ascii: bool,
    chars: usize,
    bytes: usize,
}

impl<'a> Offsets<'a> {
    fn new(text: &'a str) -> Self {
        Offsets {
            text,
            ascii: text.is_ascii(),
            chars: 0,
            bytes: 0,
        }
    }

    /// The byte offset of char `index`, or `None` past the end.
    fn byte(&mut self, index: usize) -> Option<usize> {
        if self.ascii {
            return (index <= self.text.len()).then_some(index);
        }
        if index < self.chars {
            self.chars = 0;
            self.bytes = 0;
        }
        let mut rest = self.text[self.bytes..].chars();
        while self.chars < index {
            let c = rest.next()?;
            self.chars += 1;
            self.bytes += c.len_utf8();
        }
        Some(self.bytes)
    }
}

/// Where the line holding byte `at` starts.
fn line_start(text: &str, at: usize) -> usize {
    text.as_bytes()[..at.min(text.len())]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |newline| newline + 1)
}

/// Just past the newline that ends the line holding byte `at`, or the end.
fn line_end(text: &str, at: usize) -> usize {
    let at = at.min(text.len());
    text.as_bytes()[at..]
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(text.len(), |newline| at + newline + 1)
}

/// Line numbers of byte offsets asked for in order, counting `\n` alone,
/// in time linear in the text.
#[derive(Default)]
struct Lines {
    at: usize,
    newlines: usize,
}

impl Lines {
    /// The line (from 1) of byte `at`; `None` when `at` comes before the
    /// last one asked for.
    fn number(&mut self, text: &str, at: usize) -> Option<usize> {
        let at = at.min(text.len());
        let skipped = text.as_bytes().get(self.at..at)?;
        self.newlines += skipped.iter().filter(|byte| **byte == b'\n').count();
        self.at = at;
        Some(self.newlines + 1)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const FILE: &str = "# settings\nGOOSE_MODEL: m   # kept\nextensions:\n  alpha:\n    type: stdio\n    cmd: a\n    args: [\"-y\",\n      x]\n    enabled: true\n  # between\n  beta:\n    type: stdio\n    cmd: b\n    args: []\n    enabled: false\nGOOSE_MODE: auto\n";

    #[test]
    fn con_002_yaml_entries_are_found_with_their_lines_and_values() {
        let file = yaml_file(FILE).expect("read");
        let names: Vec<&str> = file.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["alpha", "beta"]);
        assert_eq!(file.indent, 2);
        let alpha = &file.entries[0];
        assert!(FILE[alpha.span.clone()].starts_with("  alpha:\n"));
        assert!(FILE[alpha.span.clone()].ends_with("    enabled: true\n"));
        assert_eq!(
            alpha.value,
            json!({"type": "stdio", "cmd": "a", "args": ["-y", "x"], "enabled": true})
        );
        // The comment between the entries is in neither.
        let beta = &file.entries[1];
        assert!(FILE[alpha.span.end..beta.span.start].contains("# between"));
        assert!(FILE[beta.span.clone()].ends_with("    enabled: false\n"));
    }

    #[test]
    fn con_002_yaml_plain_scalars_read_as_serde_yaml_reads_them() {
        for (text, value) in [
            ("~", json!(null)),
            ("", json!(null)),
            ("True", json!(true)),
            ("FALSE", json!(false)),
            ("no", json!("no")),
            ("off", json!("off")),
            ("yes", json!("yes")),
            ("0", json!(0)),
            ("010", json!("010")),
            ("0x10", json!(16)),
            ("0o17", json!(15)),
            ("0b101", json!(5)),
            ("+5", json!(5)),
            ("-5", json!(-5)),
            ("1.5", json!(1.5)),
            ("1e3", json!(1000.0)),
            ("inf", json!("inf")),
            ("1_000", json!("1_000")),
        ] {
            assert_eq!(plain_json(text), value, "{text:?}");
        }
        assert!(plain_json(".inf").is_number());
        assert!(plain_json(".nan").is_number());
        assert!(plain_json("99999999999999999999999").is_number());
    }

    #[test]
    fn con_002_the_yaml_outside_hash_tells_kinds_apart_and_ignores_extensions() {
        let hash = |text: &str| yaml_file(text).expect("read").outside;
        assert_ne!(hash("a: 1\n"), hash("a: '1'\n"));
        assert_ne!(hash("a: 1\n"), hash("a: 1.0\n"));
        assert_eq!(hash("a: 16\n"), hash("a: 0x10\n"));
        assert_eq!(hash("a: [1, 2]\n"), hash("a:\n- 1\n- 2\n"));
        assert_ne!(hash("a: 1\nb: 2\n"), hash("b: 2\na: 1\n"));
        assert_eq!(
            hash("a: 1\nextensions:\n  x:\n    cmd: a\n"),
            hash("a: 1\nextensions:\n  y:\n    cmd: b\n")
        );
        assert_ne!(hash("a: &x 1\n"), hash("a: 1\n"));
    }

    #[test]
    fn con_002_yaml_shapes_the_edit_cannot_prove_safe_are_refused() {
        for (text, shape) in [
            ("a: &x 1\nb: *x\n", YamlShape::Alias { line: 2 }),
            ("extensions: {a: {cmd: x}}\n", YamlShape::FlowServers),
            (
                "extensions:\n  a: {cmd: x}\n",
                YamlShape::NotBlockEntry("a".to_owned()),
            ),
            (
                "extensions:\n  a: x\n",
                YamlShape::NotBlockEntry("a".to_owned()),
            ),
            ("extensions:\n  1:\n    cmd: x\n", YamlShape::KeyNotText),
            (
                "extensions:\n  a:\n    cmd: x\n  a:\n    cmd: y\n",
                YamlShape::RepeatedKey { line: 4 },
            ),
            ("a: 1\n---\nb: 2\n", YamlShape::Documents),
            ("- a\n", YamlShape::RootNotMapping),
            ("extensions: [a]\n", YamlShape::ServersNotMapping),
            ("extensions:\n  a:\n    cmd: !!str x\n", YamlShape::Tag),
            ("extensions:\n  a:\n    env: &e {A: b}\n", YamlShape::Anchor),
            ("? [a]\n: b\n", YamlShape::ComplexKey),
        ] {
            assert_eq!(yaml_file(text), Err(shape), "{text:?}");
        }
        let deep = format!("a: {}{}\n", "[".repeat(100), "]".repeat(100));
        assert_eq!(yaml_file(&deep), Err(YamlShape::TooDeep));
        assert!(matches!(
            yaml_file("a: [unclosed\n"),
            Err(YamlShape::NotYaml { .. })
        ));
        // The parser refuses a flow value back at its entry's key; an
        // explicit key (`?`) does not start its line, and the line check
        // refuses it.
        assert!(matches!(
            yaml_file("extensions:\n  a:\n    args: [x,\n  y]\n"),
            Err(YamlShape::NotYaml { .. })
        ));
        assert_eq!(
            yaml_file("extensions:\n  ? a\n  :\n    cmd: x\n"),
            Err(YamlShape::Lines("a".to_owned()))
        );
    }

    #[test]
    fn con_002_yaml_servers_counts_ids_in_any_shape() {
        assert_eq!(
            yaml_servers("extensions: {a: {cmd: x}, 'b': &q {cmd: y}, 1: {}}\n"),
            Ok(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(yaml_servers("x: 1\n"), Ok(Vec::new()));
        assert_eq!(
            yaml_servers("x: &a 1\ny: *a\n"),
            Err(YamlShape::Alias { line: 2 })
        );
    }

    #[test]
    fn con_002_a_yaml_splice_and_unsplice_give_back_the_original() {
        let file = yaml_file(FILE).expect("read");
        let removed: BTreeSet<String> = ["alpha".to_owned()].into();
        let step = yaml_step(FILE, &file, &removed);
        assert_eq!(step, 2);
        let entry = yaml_entry(
            file.indent,
            step,
            "callgate",
            "/bin/call gate: #1",
            &[
                "serve".to_owned(),
                "--config".to_owned(),
                "a \"b\"".to_owned(),
            ],
        );
        let spliced = splice_yaml(FILE, &file.entries, &removed, &entry).expect("spliced");
        let after = yaml_file(&spliced.text).expect("still read");
        assert_eq!(after.outside, file.outside);
        let names: Vec<&str> = after.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["callgate", "beta"]);
        assert_eq!(after.entries[0].value["cmd"], "/bin/call gate: #1");
        assert_eq!(after.entries[0].value["args"][2], "a \"b\"");
        let back = unsplice_yaml(
            &spliced.text,
            &after.entries,
            FILE,
            &file.entries,
            &removed,
            "callgate",
        )
        .expect("unspliced");
        assert_eq!(back, FILE);
    }

    /// Owed row 1 of the architect's read of #718: the parser's marks count
    /// characters and the spans count bytes. Non-ASCII text before and inside
    /// the entries gives each entry its own lines, byte for byte, and its
    /// value.
    #[test]
    fn con_002_yaml_entries_after_non_ascii_text_have_their_own_lines() {
        let text = "# réglages — 設定\nextensions:\n  a:\n    description: \"日本語 🚀\"\n    cmd: a\n  b:\n    cmd: \"é\"\nautre: ü\n";
        let file = yaml_file(text).expect("read");
        assert_eq!(file.entries.len(), 2);
        assert_eq!(
            &text[file.entries[0].span.clone()],
            "  a:\n    description: \"日本語 🚀\"\n    cmd: a\n"
        );
        assert_eq!(
            &text[file.entries[1].span.clone()],
            "  b:\n    cmd: \"é\"\n"
        );
        assert_eq!(file.entries[1].value, json!({"cmd": "é"}));
    }

    /// Found by `init_yaml_spans`: a carriage return alone is a line break
    /// in YAML, but an entry's lines were found by their line feeds, so its
    /// span ran on past such a break into what follows, here a top-level
    /// key. A splice that took the entry out took that key with it (the
    /// edit's check, which reads the result again, refused it). An entry
    /// whose lines hold a carriage return alone is refused; CR LF is one
    /// line break both ways, and stays.
    #[test]
    fn con_002_a_lone_carriage_return_in_a_yaml_entry_is_refused() {
        for text in [
            // The fuzz input, byte for byte after its choice byte.
            "extensions:\r\n  e:\r\n    v: 2\rxtensions:\r\n  f:\r\n    w: [1, 2]",
            "extensions:\n  e:\n    v: 2\rother: 1\n",
            "extensions:\n  e:\n    v: 2 # a comment\rother: 1\n",
            "extensions:\n  e:\r    v: 2\n",
            "extensions:\n  e:\n    v: 2\r",
        ] {
            assert_eq!(
                yaml_file(text).map(|file| file.entries.len()),
                Err(YamlShape::Lines("e".to_owned())),
                "{text:?}"
            );
        }
        let file = yaml_file("extensions:\r\n  e:\r\n    v: 2\r\nother: 1\r\n").expect("CR LF");
        assert_eq!(file.entries.len(), 1);
    }

    /// The architect's read of #718, item 5: U+0085, U+2028 and U+2029 end a
    /// line in YAML 1.1, which goose reads, and not in YAML 1.2, which this
    /// reader reads. In a comment inside an entry, one starts a line of
    /// goose's own that a splice would take out with the entry. A file that
    /// holds any of the three, anywhere, is refused, naming the first one and
    /// its line.
    #[test]
    fn con_002_a_yaml_1_1_line_break_anywhere_refuses_the_file() {
        for mark in ['\u{85}', '\u{2028}', '\u{2029}'] {
            for (text, line) in [
                (
                    format!("extensions:\n  e:\n    v: 2 # note{mark}other: 1\n"),
                    3,
                ),
                (
                    format!("# a comment{mark}\nextensions:\n  e:\n    v: 2\n"),
                    1,
                ),
                (format!("extensions:\n  e:\n    v: \"a{mark}b\"\n"), 3),
                (format!("extensions: {{}}\r\nnote: x{mark}\n"), 2),
            ] {
                assert_eq!(
                    yaml_file(&text),
                    Err(YamlShape::LineBreak { line, mark }),
                    "{text:?}"
                );
            }
        }
        assert!(yaml_file("extensions:\n  e:\n    v: \"a\\Lb\"\n").is_ok());
    }

    /// The second fuzz input of #718 (ruling 8180661409): undo puts the
    /// runs of the entries taken out next to each other, so a block scalar
    /// that ends a run keeps its value. The blank lines between two runs in
    /// the backup came after other text; after the block scalar, YAML would
    /// take them into its value, or refuse a tab.
    #[test]
    fn con_002_unsplice_keeps_a_block_scalar_that_ends_a_run() {
        for (last, blank) in [
            ("    cmd: |\n", "\t\t\n"),
            ("    cmd: |+\n      x\n", "\n"),
            ("    cmd: |\n      x\n", "            \n"),
        ] {
            let backup = format!("extensions:\n  a:\n{last}  # c\n{blank}  b:\n    k: v\n");
            let file = yaml_file(&backup).expect("read");
            let removed: BTreeSet<String> = ["a".to_owned(), "b".to_owned()].into();
            let step = yaml_step(&backup, &file, &removed);
            let entry = yaml_entry(file.indent, step, "callgate", "callgate", &[]);
            let spliced = splice_yaml(&backup, &file.entries, &removed, &entry).expect("spliced");
            let after = yaml_file(&spliced.text).expect("still read");
            let back = unsplice_yaml(
                &spliced.text,
                &after.entries,
                &backup,
                &file.entries,
                &removed,
                "callgate",
            )
            .expect("unspliced");
            let restored = yaml_file(&back).expect("the restored text reads");
            let values = |file: &YamlFile| -> Vec<(String, Value)> {
                file.entries
                    .iter()
                    .map(|entry| (entry.name.clone(), entry.value.clone()))
                    .collect()
            };
            assert_eq!(values(&restored), values(&file), "{back:?}");
        }
    }

    /// The reviewer's delta read 8182232818, finding 1: when the text
    /// between the runs is as the splice left it, undo gives the runs and
    /// that text back as they stood, so a block scalar that ends the last
    /// run takes nothing in.
    #[test]
    fn con_002_unsplice_puts_the_text_between_runs_back_in_place() {
        for (between, last) in [
            ("      # turn on later\n", "    d: |\n      notes\n"),
            ("\n  # second\n", "    d: |+\n      notes\n"),
        ] {
            let backup = format!(
                "x: 1\nextensions:\n  a:\n    cmd: a\n{between}  b:\n    cmd: b\n{last}y: 2\n"
            );
            let file = yaml_file(&backup).expect("read");
            let removed: BTreeSet<String> = ["a".to_owned(), "b".to_owned()].into();
            let step = yaml_step(&backup, &file, &removed);
            let entry = yaml_entry(file.indent, step, "callgate", "callgate", &[]);
            let spliced = splice_yaml(&backup, &file.entries, &removed, &entry).expect("spliced");
            let after = yaml_file(&spliced.text).expect("still read");
            let back = unsplice_yaml(
                &spliced.text,
                &after.entries,
                &backup,
                &file.entries,
                &removed,
                "callgate",
            )
            .expect("unspliced");
            assert_eq!(back, backup);
        }
    }

    /// A backup whose last entry ends the file with no line feed, and a
    /// line added after callgate's entry since: the entry goes back with a
    /// line feed, so the added line stays a line of its own.
    #[test]
    fn con_002_unsplice_ends_a_last_entry_with_a_line_feed_before_added_text() {
        let backup = "x: 1\nextensions:\n  a:\n    cmd: a";
        let file = yaml_file(backup).expect("read");
        let removed: BTreeSet<String> = ["a".to_owned()].into();
        let step = yaml_step(backup, &file, &removed);
        let entry = yaml_entry(file.indent, step, "callgate", "callgate", &[]);
        let spliced = splice_yaml(backup, &file.entries, &removed, &entry).expect("spliced");
        let current = format!("{}y: 2\n", spliced.text);
        let after = yaml_file(&current).expect("still read");
        let back = unsplice_yaml(
            &current,
            &after.entries,
            backup,
            &file.entries,
            &removed,
            "callgate",
        )
        .expect("unspliced");
        assert_eq!(back, "x: 1\nextensions:\n  a:\n    cmd: a\ny: 2\n");
    }

    /// The fuzz run of `init_yaml_spans` at `ccb1d993` (ruling 8180033813):
    /// an empty value (`-` or `k:` with nothing after it) has no text, but
    /// its line is its entry's. Each entry ends after its last such line,
    /// so the entries and the lines between them cover the text.
    #[test]
    fn con_002_an_entrys_lines_hold_its_empty_list_items() {
        for (text, first) in [
            (
                "extensions:\n  e:\n    k:\n    - \n    - \n",
                "  e:\n    k:\n    - \n    - \n",
            ),
            (
                "extensions:\n  e:\n    k:\n    - a\n    -",
                "  e:\n    k:\n    - a\n    -",
            ),
            (
                "extensions:\n  e:\n    k:\n    - a\n    - -\n",
                "  e:\n    k:\n    - a\n    - -\n",
            ),
            (
                "extensions:\n  e:\n    k:\n    -   # c\n  f:\n    cmd: y\n",
                "  e:\n    k:\n    -   # c\n",
            ),
            (
                "extensions:\n  e:\n    k:\n  f:\n    cmd: y\n",
                "  e:\n    k:\n",
            ),
        ] {
            let file = yaml_file(text).expect("reads");
            assert_eq!(&text[file.entries[0].span.clone()], first, "{text:?}");
            if let Some(next) = file.entries.get(1) {
                assert_eq!(file.entries[0].span.end, next.span.start, "{text:?}");
            }
        }
    }

    /// The architect's delta read of #718 (8174381135), point 1: the names
    /// reader, which counts goose's other layers, refuses the three YAML 1.1
    /// line breaks too. Behind one here is a key goose would read as an entry
    /// and this reader as a comment.
    #[test]
    fn con_002_the_names_reader_refuses_a_yaml_1_1_line_break() {
        for mark in ['\u{85}', '\u{2028}', '\u{2029}'] {
            let text = format!("extensions:\n  a:\n    cmd: a # note{mark}  b:\n    cmd: b\n");
            assert_eq!(
                yaml_servers(&text),
                Err(YamlShape::LineBreak { line: 3, mark }),
                "{text:?}"
            );
        }
    }

    /// Found by `init_yaml_spans`: a block scalar (`|`, `>`) ends, as the
    /// parser marks it, after the indentation of the line that follows it.
    /// When that line is the next entry's key, the entry's span ran on to
    /// the end of that key's line, and the entry was refused. serde_yaml,
    /// which goose saves with, writes a string of several lines as such a
    /// scalar, so a file goose wrote could not be imported. The span ends
    /// at the line feed before that line, blank lines in between included.
    #[test]
    fn con_002_a_yaml_entry_that_ends_with_a_block_scalar_ends_before_the_next() {
        for (style, gap) in [
            ("|-", ""),
            ("|", ""),
            (">", ""),
            ("|+", "\n\n"),
            ("|", "\n"),
        ] {
            let text = format!(
                "extensions:\n  a:\n    cmd: a\n    description: {style}\n      line one\n      \
                 line two\n{gap}  b:\n    cmd: b\n"
            );
            let file = yaml_file(&text).unwrap_or_else(|shape| panic!("{shape:?}: {text:?}"));
            let a = &file.entries[0];
            let b = &file.entries[1];
            assert_eq!(&text[b.span.clone()], "  b:\n    cmd: b\n", "{text:?}");
            assert_eq!(a.span.end, b.span.start, "{text:?}");
            assert!(text[a.span.clone()].starts_with("  a:\n"), "{text:?}");
        }
        // The same last in the file, and before a top-level key.
        for after in ["", "other: 1\n"] {
            let text =
                format!("extensions:\n  a:\n    description: |-\n      one\n      two\n{after}");
            let file = yaml_file(&text).unwrap_or_else(|shape| panic!("{shape:?}: {text:?}"));
            assert_eq!(
                &text[file.entries[0].span.clone()],
                "  a:\n    description: |-\n      one\n      two\n"
            );
        }
    }
}
