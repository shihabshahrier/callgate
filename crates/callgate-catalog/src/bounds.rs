//! Structural bounds on a server's schema, checked before it is compiled
//! (#334, rulings on #334). A tool's `inputSchema` and `outputSchema` are
//! its server's text (threat model A1, A2). Compiling a schema whose
//! `$ref`s chain thousands deep overflows the compiling thread's stack,
//! which aborts `serve`: no `Result` and no `catch_unwind` stops it. So a
//! schema is walked first, without recursion, and refused when it passes a
//! bound:
//!
//! - **the chain:** the `$ref` targets reached from the root, each followed
//!   into the next, at most [`MAX_REF_CHAIN`] deep. Targets that reach one
//!   another (a recursive schema, such as a tree) count as their number,
//!   since compiling them nests at most that deep before `jsonschema`
//!   compiles the recursion lazily. A `$ref` the walk cannot resolve inside
//!   the document (a URI, or a relative or remote reference, which
//!   `jsonschema` refuses unless it is a bundled meta-schema) counts as one
//!   more link, never as none. A schema with an embedded `$id` changes what
//!   a `#` fragment means inside it, so every `$ref` in it counts as a link
//!   of one chain;
//! - **the `$ref`s:** at most [`MAX_REFS`] in the whole schema;
//! - **the `$defs` and `definitions` entries:** at most [`MAX_DEFS`];
//! - **an alias loop** (`d0 = {"$ref": d1}`, `d1 = {"$ref": d0}`): schemas
//!   that are each only a `$ref` to the next, back to the first. It
//!   constrains nothing, and it is refused with a message of its own.
//!
//! The nesting depth is serde_json's limit on what callgate parses (128).

use std::collections::HashMap;
use std::fmt;

use serde_json::Value;

/// Most `$ref` targets one chain may follow from the root.
pub const MAX_REF_CHAIN: usize = 64;

/// Most `$ref`s (`$ref`, `$dynamicRef`, `$recursiveRef`) a schema may hold.
pub const MAX_REFS: usize = 4_096;

/// Most `$defs` and `definitions` entries a schema may hold, together.
pub const MAX_DEFS: usize = 4_096;

/// Most hops of an alias loop a refusal names.
const NAMED_HOPS: usize = 4;

/// Most characters of a pointer a refusal names.
const NAMED_POINTER_CHARS: usize = 64;

/// The bound a schema passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverBound {
    /// Its `$ref`s chain deeper than [`MAX_REF_CHAIN`].
    Chain,
    /// It holds more than [`MAX_REFS`] `$ref`s.
    Refs,
    /// It holds more than [`MAX_DEFS`] `$defs` and `definitions` entries.
    Defs,
    /// Schemas that are each only a `$ref` loop back to the first: the
    /// loop's pointers, the first named again at the end.
    Loop(Vec<String>),
}

impl fmt::Display for OverBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain => write!(
                f,
                "its `$ref`s chain more than {MAX_REF_CHAIN} deep, the most callgate compiles"
            ),
            Self::Refs => write!(
                f,
                "it holds more than {MAX_REFS} `$ref`s, the most callgate compiles"
            ),
            Self::Defs => write!(
                f,
                "it holds more than {MAX_DEFS} `$defs` and `definitions` entries, the most \
                 callgate compiles"
            ),
            Self::Loop(pointers) => {
                let mut named: Vec<String> = pointers
                    .iter()
                    .take(NAMED_HOPS)
                    .map(|pointer| format!("`#{}`", cut(pointer)))
                    .collect();
                if pointers.len() > NAMED_HOPS {
                    named.push("…".to_owned());
                }
                write!(
                    f,
                    "its `$ref`s loop with nothing between them ({}), so it constrains nothing",
                    named.join(" → ")
                )
            }
        }
    }
}

/// `pointer`, cut at [`NAMED_POINTER_CHARS`] characters.
fn cut(pointer: &str) -> String {
    if pointer.chars().count() <= NAMED_POINTER_CHARS {
        return pointer.to_owned();
    }
    let mut out: String = pointer.chars().take(NAMED_POINTER_CHARS).collect();
    out.push('…');
    out
}

/// One `$ref` of the schema: where it is, and what it names.
struct Ref {
    /// The pointer of the object that holds it.
    at: Vec<String>,
    target: String,
    /// Whether the holding object is only this `$ref` (an alias).
    alias: bool,
}

/// Checks `schema` against the bounds (see the module's docs).
pub fn check_bounds(schema: &Value) -> Result<(), OverBound> {
    let mut refs: Vec<Ref> = Vec::new();
    let mut defs = 0usize;
    let mut anchors: HashMap<String, Vec<String>> = HashMap::new();
    let mut embedded_id = false;
    // Every object and array of the document, without recursion.
    let mut stack: Vec<(&Value, Vec<String>)> = vec![(schema, Vec::new())];
    while let Some((value, at)) = stack.pop() {
        match value {
            Value::Object(fields) => {
                for keyword in ["$ref", "$dynamicRef", "$recursiveRef"] {
                    if let Some(Value::String(target)) = fields.get(keyword) {
                        if refs.len() >= MAX_REFS {
                            return Err(OverBound::Refs);
                        }
                        refs.push(Ref {
                            at: at.clone(),
                            target: target.clone(),
                            alias: keyword == "$ref"
                                && fields
                                    .keys()
                                    .all(|key| constrains_nothing(key) || key == "$ref"),
                        });
                    }
                }
                for keyword in ["$defs", "definitions"] {
                    if let Some(Value::Object(entries)) = fields.get(keyword) {
                        defs = defs.saturating_add(entries.len());
                        if defs > MAX_DEFS {
                            return Err(OverBound::Defs);
                        }
                    }
                }
                for keyword in ["$anchor", "$dynamicAnchor"] {
                    if let Some(Value::String(name)) = fields.get(keyword) {
                        anchors.entry(name.clone()).or_insert_with(|| at.clone());
                    }
                }
                match fields.get("$id") {
                    // Draft 6 and 7: a fragment-only `$id` is an anchor.
                    Some(Value::String(id)) if id.starts_with('#') => {
                        anchors
                            .entry(id[1..].to_owned())
                            .or_insert_with(|| at.clone());
                    }
                    Some(Value::String(_)) if !at.is_empty() => embedded_id = true,
                    _ => {}
                }
                for (key, child) in fields {
                    if matches!(child, Value::Object(_) | Value::Array(_)) {
                        let mut below = at.clone();
                        below.push(key.clone());
                        stack.push((child, below));
                    }
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    if matches!(child, Value::Object(_) | Value::Array(_)) {
                        let mut below = at.clone();
                        below.push(index.to_string());
                        stack.push((child, below));
                    }
                }
            }
            _ => {}
        }
    }
    if refs.is_empty() {
        return Ok(());
    }
    // An embedded `$id` makes `#` mean that resource inside it: every
    // `$ref` counts as a link of one chain.
    if embedded_id {
        return if refs.len() > MAX_REF_CHAIN {
            Err(OverBound::Chain)
        } else {
            Ok(())
        };
    }
    Graph::of(schema, &refs, &anchors).check()
}

/// Keys that do not constrain a value, so an object of them and a `$ref`
/// is an alias of its target.
fn constrains_nothing(key: &str) -> bool {
    matches!(
        key,
        "$comment"
            | "title"
            | "description"
            | "$schema"
            | "$id"
            | "$anchor"
            | "$dynamicAnchor"
            | "$defs"
            | "definitions"
            | "examples"
            | "default"
            | "deprecated"
            | "readOnly"
            | "writeOnly"
    )
}

/// What a `$ref`'s target is.
enum Resolved {
    /// The node at this pointer.
    At(Vec<String>),
    /// Outside the document, or nothing in it: a leaf link.
    Outside,
}

/// The target of `$ref` `target`: `#` and `#/pointer` against the document,
/// `#name` against its anchors; anything else is outside.
fn resolve(schema: &Value, target: &str, anchors: &HashMap<String, Vec<String>>) -> Resolved {
    let Some(fragment) = target.strip_prefix('#') else {
        return Resolved::Outside;
    };
    if fragment.is_empty() {
        return Resolved::At(Vec::new());
    }
    let Some(pointer) = fragment.strip_prefix('/') else {
        return match anchors.get(fragment) {
            Some(at) => Resolved::At(at.clone()),
            None => Resolved::Outside,
        };
    };
    let Some(decoded) = percent_decoded(pointer) else {
        return Resolved::Outside;
    };
    let segments: Vec<String> = decoded
        .split('/')
        .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
        .collect();
    let mut node = schema;
    for segment in &segments {
        node = match node {
            Value::Object(fields) => match fields.get(segment) {
                Some(child) => child,
                None => return Resolved::Outside,
            },
            Value::Array(items) => match segment.parse::<usize>().ok().and_then(|i| items.get(i)) {
                Some(child) => child,
                None => return Resolved::Outside,
            },
            _ => return Resolved::Outside,
        };
    }
    Resolved::At(segments)
}

/// `text` with its `%XX` escapes decoded, if they make UTF-8.
fn percent_decoded(text: &str) -> Option<String> {
    if !text.contains('%') {
        return Some(text.to_owned());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = text.get(index + 1..index + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The `$ref` targets as a graph: node 0 is the root, and a node has an edge
/// to each target of a `$ref` inside it.
struct Graph {
    /// Each node's pointer.
    pointers: Vec<Vec<String>>,
    /// Each node's edges.
    edges: Vec<Vec<usize>>,
    /// Each node's `$ref`s the walk cannot follow.
    leaves: Vec<usize>,
    /// Each node's alias target: the node it is only a `$ref` to.
    alias: Vec<Option<usize>>,
}

impl Graph {
    fn of(schema: &Value, refs: &[Ref], anchors: &HashMap<String, Vec<String>>) -> Graph {
        let mut index: HashMap<Vec<String>, usize> = HashMap::new();
        let mut pointers = vec![Vec::new()];
        index.insert(Vec::new(), 0);
        let mut targets = Vec::with_capacity(refs.len());
        for found in refs {
            let target = match resolve(schema, &found.target, anchors) {
                Resolved::At(at) => Some(*index.entry(at.clone()).or_insert_with(|| {
                    pointers.push(at);
                    pointers.len() - 1
                })),
                Resolved::Outside => None,
            };
            targets.push(target);
        }
        let nodes = pointers.len();
        let mut edges = vec![Vec::new(); nodes];
        let mut leaves = vec![0usize; nodes];
        let mut alias = vec![None; nodes];
        for (found, target) in refs.iter().zip(&targets) {
            // Every node the `$ref` sits inside: its holder and each
            // ancestor that is a node.
            for depth in (0..=found.at.len()).rev() {
                let Some(&holder) = index.get(&found.at[..depth]) else {
                    continue;
                };
                match target {
                    Some(target) => edges[holder].push(*target),
                    None => leaves[holder] = leaves[holder].saturating_add(1),
                }
                if depth == found.at.len() && found.alias {
                    alias[holder] = *target;
                }
            }
        }
        for list in &mut edges {
            list.sort_unstable();
            list.dedup();
        }
        Graph {
            pointers,
            edges,
            leaves,
            alias,
        }
    }

    fn check(&self) -> Result<(), OverBound> {
        self.alias_loop()?;
        if self.chain() > MAX_REF_CHAIN {
            return Err(OverBound::Chain);
        }
        Ok(())
    }

    /// An alias loop, if the aliases make one.
    fn alias_loop(&self) -> Result<(), OverBound> {
        let nodes = self.pointers.len();
        // 0: not seen; 1: on the path being followed; 2: done.
        let mut state = vec![0u8; nodes];
        for start in 0..nodes {
            if state[start] != 0 {
                continue;
            }
            let mut path = Vec::new();
            let mut node = Some(start);
            while let Some(current) = node {
                match state[current] {
                    0 => {
                        state[current] = 1;
                        path.push(current);
                        node = self.alias[current];
                    }
                    1 => {
                        let from = path.iter().position(|n| *n == current).unwrap_or(0);
                        let mut named: Vec<String> = path[from..]
                            .iter()
                            .map(|n| pointer_text(&self.pointers[*n]))
                            .collect();
                        named.push(pointer_text(&self.pointers[current]));
                        return Err(OverBound::Loop(named));
                    }
                    _ => break,
                }
            }
            for n in path {
                state[n] = 2;
            }
        }
        Ok(())
    }

    /// The longest chain from the root, in links: the strongly connected
    /// groups of nodes, each weighing its size, along the longest path, and
    /// a link for a `$ref` the walk cannot follow at its end.
    fn chain(&self) -> usize {
        let (group_of, groups) = self.groups();
        let count = groups.len();
        // Each group's weight, its edges to other groups, and its leaves.
        let mut weight = vec![0usize; count];
        let mut leaf = vec![false; count];
        let mut out: Vec<Vec<usize>> = vec![Vec::new(); count];
        for (node, group) in group_of.iter().enumerate() {
            weight[*group] += 1;
            leaf[*group] |= self.leaves[node] > 0;
            for next in &self.edges[node] {
                let other = group_of[*next];
                if other != *group {
                    out[*group].push(other);
                }
            }
        }
        // Tarjan numbers groups in reverse topological order: a group's
        // successors come first, so one pass in order finds each longest
        // path.
        let mut longest = vec![0usize; count];
        for group in 0..count {
            let below = out[group]
                .iter()
                .map(|next| longest[*next])
                .max()
                .unwrap_or(usize::from(leaf[group]));
            longest[group] = weight[group].saturating_add(below.max(usize::from(leaf[group])));
        }
        // The root is not a link.
        longest[group_of[0]].saturating_sub(1)
    }

    /// The strongly connected groups (iterative Tarjan): each node's group,
    /// and the groups, numbered so a group's successors come before it.
    fn groups(&self) -> (Vec<usize>, Vec<Vec<usize>>) {
        let nodes = self.pointers.len();
        let mut number = vec![usize::MAX; nodes];
        let mut low = vec![0usize; nodes];
        let mut on_stack = vec![false; nodes];
        let mut stack: Vec<usize> = Vec::new();
        let mut group_of = vec![usize::MAX; nodes];
        let mut groups: Vec<Vec<usize>> = Vec::new();
        let mut next_number = 0usize;
        for start in 0..nodes {
            if number[start] != usize::MAX {
                continue;
            }
            // (node, index of its next edge)
            let mut work: Vec<(usize, usize)> = vec![(start, 0)];
            number[start] = next_number;
            low[start] = next_number;
            next_number += 1;
            stack.push(start);
            on_stack[start] = true;
            while let Some(&mut (node, ref mut edge)) = work.last_mut() {
                if let Some(&next) = self.edges[node].get(*edge) {
                    *edge += 1;
                    if number[next] == usize::MAX {
                        number[next] = next_number;
                        low[next] = next_number;
                        next_number += 1;
                        stack.push(next);
                        on_stack[next] = true;
                        work.push((next, 0));
                    } else if on_stack[next] {
                        low[node] = low[node].min(number[next]);
                    }
                    continue;
                }
                work.pop();
                if let Some(&(parent, _)) = work.last() {
                    low[parent] = low[parent].min(low[node]);
                }
                if low[node] == number[node] {
                    let mut group = Vec::new();
                    while let Some(member) = stack.pop() {
                        on_stack[member] = false;
                        group_of[member] = groups.len();
                        group.push(member);
                        if member == node {
                            break;
                        }
                    }
                    groups.push(group);
                }
            }
        }
        (group_of, groups)
    }
}

/// A pointer as a `$ref` writes it after `#`.
fn pointer_text(segments: &[String]) -> String {
    segments
        .iter()
        .map(|segment| format!("/{}", segment.replace('~', "~0").replace('/', "~1")))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn chain(links: usize) -> Value {
        let mut defs = serde_json::Map::new();
        for i in 0..links {
            defs.insert(
                format!("d{i}"),
                json!({"$ref": format!("#/$defs/d{}", i + 1)}),
            );
        }
        defs.insert(format!("d{links}"), json!({"type": "object"}));
        json!({"$defs": defs, "$ref": "#/$defs/d0"})
    }

    #[test]
    fn gat_002_a_ref_chain_is_bounded_at_64_links() {
        // The root's `$ref` to d0 is the first link.
        assert_eq!(check_bounds(&chain(63)), Ok(()));
        assert_eq!(check_bounds(&chain(64)), Err(OverBound::Chain));
        // 10,001 `$defs` entries: the first bound the walk meets.
        assert_eq!(check_bounds(&chain(10_000)), Err(OverBound::Defs));
        // 4,097 `$ref`s with few `$defs`: the `$ref` bound.
        let many: Vec<Value> = (0..=MAX_REFS)
            .map(|_| json!({"$ref": "#/$defs/s"}))
            .collect();
        let refs = json!({"$defs": {"s": {"type": "string"}}, "anyOf": many});
        assert_eq!(check_bounds(&refs), Err(OverBound::Refs));
    }

    #[test]
    fn gat_002_a_chain_through_keywords_counts_too() {
        let mut defs = serde_json::Map::new();
        for i in 0..70 {
            defs.insert(
                format!("d{i}"),
                json!({"properties": {"x": {"$ref": format!("#/$defs/d{}", i + 1)}}}),
            );
        }
        defs.insert("d70".to_owned(), json!({"type": "string"}));
        let schema = json!({"$defs": defs, "properties": {"a": {"$ref": "#/$defs/d0"}}});
        assert_eq!(check_bounds(&schema), Err(OverBound::Chain));
    }

    #[test]
    fn gat_002_a_recursive_tree_is_allowed_and_an_alias_loop_refused() {
        let tree = json!({
            "$defs": {"node": {"properties": {
                "value": {"type": "string"},
                "children": {"type": "array", "items": {"$ref": "#/$defs/node"}}
            }}},
            "$ref": "#/$defs/node"
        });
        assert_eq!(check_bounds(&tree), Ok(()));
        assert_eq!(check_bounds(&json!({"not": {"$ref": "#"}})), Ok(()));
        let looped = json!({
            "$defs": {"d0": {"$ref": "#/$defs/d1"}, "d1": {"$ref": "#/$defs/d0"}},
            "properties": {"a": {"$ref": "#/$defs/d0"}}
        });
        let Err(OverBound::Loop(named)) = check_bounds(&looped) else {
            panic!("an alias loop passed");
        };
        assert_eq!(named.first(), named.last());
        assert!(named.iter().any(|p| p == "/$defs/d0"), "{named:?}");
        assert_eq!(
            check_bounds(&json!({"$ref": "#"})).map_err(|e| matches!(e, OverBound::Loop(_))),
            Err(true)
        );
    }

    #[test]
    fn gat_002_a_ring_of_recursive_defs_counts_its_size() {
        // 80 `$defs`, each referring to the next and the last to the first,
        // through a keyword: one group of 80, past the chain bound.
        let mut defs = serde_json::Map::new();
        for i in 0..80 {
            defs.insert(
                format!("d{i}"),
                json!({"items": {"$ref": format!("#/$defs/d{}", (i + 1) % 80)}}),
            );
        }
        let schema = json!({"$defs": defs, "$ref": "#/$defs/d0"});
        assert_eq!(check_bounds(&schema), Err(OverBound::Chain));
    }

    #[test]
    fn gat_002_refs_defs_and_unresolved_refs_are_counted() {
        let mut defs = serde_json::Map::new();
        for i in 0..=MAX_DEFS {
            defs.insert(format!("d{i}"), json!({"type": "string"}));
        }
        assert_eq!(check_bounds(&json!({"$defs": defs})), Err(OverBound::Defs));
        // A `$ref` outside the document is a link of its own.
        assert_eq!(
            check_bounds(&json!({"$ref": "https://example.com/s.json"})),
            Ok(())
        );
        // An embedded `$id`: every `$ref` is a link of one chain.
        let mut ids = serde_json::Map::new();
        for i in 0..=MAX_REF_CHAIN {
            ids.insert(
                format!("d{i}"),
                json!({"$id": format!("urn:d{i}"), "$ref": format!("urn:d{}", i + 1)}),
            );
        }
        assert_eq!(check_bounds(&json!({"$defs": ids})), Err(OverBound::Chain));
        // Anchors and percent-encoded pointers resolve.
        let anchored = json!({
            "$defs": {"a b": {"$anchor": "here", "type": "string"}},
            "properties": {"x": {"$ref": "#here"}, "y": {"$ref": "#/$defs/a%20b"}}
        });
        assert_eq!(check_bounds(&anchored), Ok(()));
    }

    #[test]
    fn gat_002_a_refusal_names_its_bound() {
        assert!(OverBound::Chain.to_string().contains("64"));
        assert!(OverBound::Refs.to_string().contains("4096"));
        assert!(OverBound::Defs.to_string().contains("4096"));
        let long = "x".repeat(500);
        let named = OverBound::Loop(vec![
            long.clone(),
            long.clone(),
            long.clone(),
            long.clone(),
            long.clone(),
            long,
        ])
        .to_string();
        assert!(named.chars().count() < 600, "{named}");
        assert!(named.contains('…'));
    }
}
