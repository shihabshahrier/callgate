//! GAT-003 criterion 11 (ruling 3 on #207; fix 4 of the re-review of
//! #240): the code that decides calls names no path to a clock, I/O, the
//! environment, a process, a thread or randomness. A list of banned
//! functions misses new ones, so this refuses whole modules instead. It
//! parses every `src/**/*.rs` of each crate with `syn` and refuses any path
//! that goes through one of [`REFUSED`]: in items, types, expressions,
//! patterns and attributes, inside macro calls too, after expanding the
//! file's `use` imports and renames. A `core::` or `alloc::` path counts as
//! its `std::` twin. [`ALLOWED`] names each exception and why. Items
//! under `#[cfg(test)]` are skipped: unit tests never run in a decision (the
//! policy's timing test reads the clock).
//!
//! `clippy.toml` stays, for methods reached without a path (`p.exists()`
//! on a `Path` a caller passes in), and so does its probe test.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proc_macro2::{Span, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{Attribute, Ident, Item, ItemExternCrate, ItemUse, Macro, Meta, UseTree};

/// The crates whose code decides calls.
const CRATES: [&str; 2] = ["callgate-policy", "callgate-gate"];

/// What no path may go through, the path itself included.
const REFUSED: &[&str] = &[
    "std::fs",
    "std::net",
    "std::env",
    "std::process",
    "std::thread",
    "std::os",
    "std::io",
    "std::time::SystemTime",
    "std::time::Instant",
    "std::collections::hash_map::RandomState",
    // The same type, re-exported since Rust 1.76.
    "std::hash::RandomState",
    "std::sync::mpsc",
    "tokio",
    "rand",
    "getrandom",
    "chrono",
];

/// Macros that write to the process's output, reached without a path.
const REFUSED_MACROS: [&str; 5] = ["print", "println", "eprint", "eprintln", "dbg"];

/// Macros that pull in another file's code or bytes, which this test does
/// not read (#261 ruling 3): each fails the test, and none is followed.
const INCLUDE_MACROS: [&str; 3] = ["include", "include_str", "include_bytes"];

/// The exceptions, each with why: a path under one of these is not
/// refused. None is needed today. `std::time::Duration` (a length of time,
/// no clock) and `std::fmt::Write` (formatting into a string) are not
/// refused to begin with; `std::io::Write` would need an entry here.
const ALLOWED: &[(&str, &str)] = &[];

/// The roots that count as `std`.
const STD_ROOTS: [&str; 3] = ["std", "core", "alloc"];

/// A path, as `::`-joined segments, with `core` and `alloc` read as `std`.
fn normal(segments: &[String]) -> String {
    let mut segments = segments.to_vec();
    if let Some(first) = segments.first_mut()
        && STD_ROOTS.contains(&first.as_str())
    {
        "std".clone_into(first);
    }
    segments.join("::")
}

/// Whether `path` is `prefix` or goes through it.
fn under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with("::"))
}

/// Why `path` is refused, if it is: the entry of [`REFUSED`] it goes
/// through.
fn refused(path: &str) -> Option<&'static str> {
    if ALLOWED.iter().any(|(allowed, _)| under(path, allowed)) {
        return None;
    }
    REFUSED.iter().copied().find(|prefix| under(path, prefix))
}

/// One refused path in one file.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Finding {
    line: usize,
    path: String,
    entry: &'static str,
}

/// The names a file's `use` items and `extern crate` renames bring into
/// scope, each with the paths it may stand for. Scopes are not told apart:
/// a name imported anywhere in the file is expanded everywhere, so a path
/// is checked against every import of its first segment.
#[derive(Default)]
struct Imports {
    names: BTreeMap<String, BTreeSet<String>>,
    /// Glob imports, as the path before `*`, with their lines.
    globs: Vec<(usize, String)>,
    /// Each imported path, with its line, refused or not.
    paths: Vec<(usize, String)>,
}

impl Imports {
    fn tree(&mut self, prefix: &mut Vec<String>, tree: &UseTree) {
        match tree {
            UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.tree(prefix, &path.tree);
                prefix.pop();
            }
            UseTree::Name(name) => self.import(prefix, &name.ident, &name.ident),
            UseTree::Rename(rename) => self.import(prefix, &rename.ident, &rename.rename),
            UseTree::Glob(glob) => {
                let line = line_of(glob.star_token.span);
                self.globs.push((line, self.expand(prefix)));
            }
            UseTree::Group(group) => {
                for tree in &group.items {
                    self.tree(prefix, tree);
                }
            }
        }
    }

    /// `use prefix::ident as name;`, where `self` names the prefix itself.
    fn import(&mut self, prefix: &[String], ident: &Ident, name: &Ident) {
        let mut full = prefix.to_vec();
        if ident != "self" {
            full.push(ident.to_string());
        }
        let full = self.expand(&full);
        self.paths.push((line_of(ident.span()), full.clone()));
        let name = if name == "self" {
            prefix.last().cloned().unwrap_or_default()
        } else {
            name.to_string()
        };
        if name != "_" {
            self.names.entry(name).or_default().insert(full);
        }
    }

    /// The path `segments` stands for, its first segment expanded through
    /// an import once (imports of imports are expanded as they are added).
    fn expand(&self, segments: &[String]) -> String {
        self.expansions(segments)
            .into_iter()
            .next()
            .unwrap_or_default()
    }

    /// Every path `segments` may stand for.
    fn expansions(&self, segments: &[String]) -> Vec<String> {
        let Some((first, rest)) = segments.split_first() else {
            return Vec::new();
        };
        match self.names.get(first) {
            Some(targets) if !STD_ROOTS.contains(&first.as_str()) => targets
                .iter()
                .map(|target| {
                    let mut path = vec![target.clone()];
                    path.extend(rest.iter().cloned());
                    normal(&path)
                })
                .collect(),
            _ => vec![normal(segments)],
        }
    }
}

/// First pass: the file's imports, in every module, function and block.
impl<'ast> Visit<'ast> for Imports {
    fn visit_item(&mut self, item: &'ast Item) {
        if !test_only(item) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_use(&mut self, item: &'ast ItemUse) {
        self.tree(&mut Vec::new(), &item.tree);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast ItemExternCrate) {
        let name = item
            .rename
            .as_ref()
            .map_or(&item.ident, |(_, rename)| rename);
        self.paths.push((
            line_of(item.ident.span()),
            normal(&[item.ident.to_string()]),
        ));
        self.names
            .entry(name.to_string())
            .or_default()
            .insert(normal(&[item.ident.to_string()]));
    }
}

/// Second pass: every path in the file, expanded through its imports.
struct Paths<'i> {
    imports: &'i Imports,
    findings: Vec<Finding>,
}

impl Paths<'_> {
    fn check(&mut self, line: usize, segments: &[String]) {
        for path in self.imports.expansions(segments) {
            if let Some(entry) = refused(&path) {
                self.findings.push(Finding { line, path, entry });
            }
        }
    }

    /// The paths in a token stream that `syn` leaves unparsed (a macro's
    /// input, an attribute's arguments): each run of `a::b::c`, a single
    /// name included, so that an imported name used alone is checked too.
    fn tokens(&mut self, tokens: TokenStream) {
        let mut segments: Vec<String> = Vec::new();
        let mut line = 0;
        let mut colons = 0;
        let flush = |this: &mut Self, segments: &mut Vec<String>, line: usize| {
            if !segments.is_empty() {
                this.check(line, segments);
                segments.clear();
            }
        };
        for token in tokens {
            match token {
                TokenTree::Ident(ident) => {
                    if colons != 2 {
                        flush(self, &mut segments, line);
                        line = line_of(ident.span());
                    }
                    colons = 0;
                    segments.push(ident.to_string());
                }
                TokenTree::Punct(punct) if punct.as_char() == ':' => {
                    colons += 1;
                    if colons > 2 {
                        flush(self, &mut segments, line);
                        colons = 0;
                    }
                }
                TokenTree::Group(group) => {
                    flush(self, &mut segments, line);
                    colons = 0;
                    self.tokens(group.stream());
                }
                _ => {
                    flush(self, &mut segments, line);
                    colons = 0;
                }
            }
        }
        flush(self, &mut segments, line);
    }
}

impl<'ast> Visit<'ast> for Paths<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if !test_only(item) {
            visit::visit_item(self, item);
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        if let Some(first) = path.segments.first() {
            self.check(line_of(first.ident.span()), &segments);
        }
        visit::visit_path(self, path);
    }

    // `use` items were read in the first pass, their paths checked there.
    fn visit_item_use(&mut self, _: &'ast ItemUse) {}

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if let Some(last) = mac.path.segments.last() {
            let name = last.ident.to_string();
            let reached_without_a_path = mac.path.segments.len() == 1
                || STD_ROOTS.contains(&mac.path.segments[0].ident.to_string().as_str());
            if reached_without_a_path && REFUSED_MACROS.contains(&name.as_str()) {
                self.findings.push(Finding {
                    line: line_of(last.ident.span()),
                    path: format!("{name}!"),
                    entry: "a macro that writes to the process's output",
                });
            }
            // #261 ruling 3: code or data from another file is not read by
            // this test, so pulling it in fails, whatever it holds.
            if reached_without_a_path && INCLUDE_MACROS.contains(&name.as_str()) {
                self.findings.push(Finding {
                    line: line_of(last.ident.span()),
                    path: format!("{name}!"),
                    entry: "a macro that includes a file this test does not read",
                });
            }
        }
        visit::visit_macro(self, mac);
        self.tokens(mac.tokens.clone());
    }

    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        // #261 ruling 3: `#[path = "…"]` loads a module from a file this
        // test does not read, so it fails, and is not followed. So does a
        // `path` inside `cfg_attr`.
        let conditional_path = attribute.path().is_ident("cfg_attr")
            && matches!(&attribute.meta, Meta::List(list)
                if list.tokens.clone().into_iter().any(|t| matches!(t, TokenTree::Ident(i) if i == "path")));
        if attribute.path().is_ident("path") || conditional_path {
            self.findings.push(Finding {
                line: line_of(attribute.pound_token.span),
                path: "#[path]".into(),
                entry: "an attribute that loads a module from a file this test does not read",
            });
        }
        visit::visit_attribute(self, attribute);
        if let Meta::List(list) = &attribute.meta {
            self.tokens(list.tokens.clone());
        }
    }
}

/// Whether `item` is compiled for tests only: `#[cfg(test)]`, exactly.
fn test_only(item: &Item) -> bool {
    let attributes: &[Attribute] = match item {
        Item::Const(item) => &item.attrs,
        Item::Enum(item) => &item.attrs,
        Item::ExternCrate(item) => &item.attrs,
        Item::Fn(item) => &item.attrs,
        Item::ForeignMod(item) => &item.attrs,
        Item::Impl(item) => &item.attrs,
        Item::Macro(item) => &item.attrs,
        Item::Mod(item) => &item.attrs,
        Item::Static(item) => &item.attrs,
        Item::Struct(item) => &item.attrs,
        Item::Trait(item) => &item.attrs,
        Item::TraitAlias(item) => &item.attrs,
        Item::Type(item) => &item.attrs,
        Item::Union(item) => &item.attrs,
        Item::Use(item) => &item.attrs,
        _ => &[],
    };
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<Ident>()
                .is_ok_and(|ident| ident == "test")
    })
}

fn line_of(span: Span) -> usize {
    span.start().line
}

/// The refused paths in one file's source.
fn findings_in(source: &str) -> Result<Vec<Finding>, syn::Error> {
    let file = syn::parse_file(source)?;
    let mut imports = Imports::default();
    imports.visit_file(&file);
    let mut paths = Paths {
        imports: &imports,
        findings: Vec::new(),
    };
    for (line, path) in &imports.paths {
        if let Some(entry) = refused(path) {
            paths.findings.push(Finding {
                line: *line,
                path: path.clone(),
                entry,
            });
        }
    }
    for (line, path) in &imports.globs {
        let root = path.split("::").next().unwrap_or_default();
        if root == "std" || refused(path).is_some() {
            paths.findings.push(Finding {
                line: *line,
                path: format!("{path}::*"),
                entry: "a glob import from the standard library",
            });
        }
    }
    paths.visit_file(&file);
    let mut findings = paths.findings;
    findings.sort();
    findings.dedup();
    Ok(findings)
}

fn crate_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .join(name)
}

/// Every `.rs` file under `dir`, sorted.
fn sources(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

#[test]
fn gat_003_the_deciding_crates_name_no_path_to_a_clock_io_or_randomness() {
    let mut found = Vec::new();
    let mut files = 0;
    for name in CRATES {
        let src = crate_dir(name).join("src");
        for file in sources(&src) {
            files += 1;
            let source = std::fs::read_to_string(&file).expect("a source file");
            let shown = file
                .strip_prefix(crate_dir(name).parent().expect("crates/"))
                .unwrap_or(&file)
                .display()
                .to_string();
            let findings =
                findings_in(&source).unwrap_or_else(|e| panic!("{shown} does not parse: {e}"));
            found.extend(
                findings
                    .into_iter()
                    .map(|f| format!("crates/{shown}:{}: `{}` ({})", f.line, f.path, f.entry)),
            );
        }
    }
    assert!(files >= 4, "found only {files} source files");
    assert!(
        found.is_empty(),
        "the code that decides calls goes through refused paths:\n{}",
        found.join("\n")
    );
}

/// Each form a refused path can take is found; allowed ones are not.
#[test]
fn gat_003_the_path_test_finds_each_form() {
    let found_in = |source: &str| -> Vec<String> {
        findings_in(source)
            .expect("parses")
            .into_iter()
            .map(|f| f.path)
            .collect()
    };
    for (source, path) in [
        ("fn f() { let _ = std::fs::read(\"x\"); }", "std::fs::read"),
        (
            "fn f() { let _ = ::std::env::var(\"x\"); }",
            "std::env::var",
        ),
        (
            "fn f() { core::time::Instant::now(); }",
            "std::time::Instant::now",
        ),
        ("use std::io;", "std::io"),
        ("use std::{fmt, thread::{self, sleep}};", "std::thread"),
        (
            "use std::time; fn f() { time::Instant::now(); }",
            "std::time::Instant::now",
        ),
        (
            "use std::time as t; fn f() { t::SystemTime::now(); }",
            "std::time::SystemTime::now",
        ),
        (
            "use std as s; fn f() { s::process::id(); }",
            "std::process::id",
        ),
        (
            "extern crate std as s; fn f() { s::process::exit(1); }",
            "std::process::exit",
        ),
        ("fn f(_: std::net::UdpSocket) {}", "std::net::UdpSocket"),
        (
            "struct S(std::sync::mpsc::Sender<u8>);",
            "std::sync::mpsc::Sender",
        ),
        (
            "fn f() { let _ = std::hash::RandomState::default(); }",
            "std::hash::RandomState::default",
        ),
        (
            "fn f() { assert!(std::fs::metadata(\"x\").is_ok()); }",
            "std::fs::metadata",
        ),
        (
            "use std::time::Instant; fn f() { format!(\"{:?}\", Instant::now()); }",
            "std::time::Instant::now",
        ),
        ("#[tokio::main] async fn main() {}", "tokio::main"),
        ("fn f() { let _: u8 = rand::random(); }", "rand::random"),
        ("fn f() { println!(\"x\"); }", "println!"),
        ("fn f() { std::dbg!(1); }", "dbg!"),
        ("use std::time::*;", "std::time::*"),
        (
            "mod m { pub fn f() { let _ = std::os::unix::net::UnixStream::connect(\"x\"); } }",
            "std::os::unix::net::UnixStream::connect",
        ),
        (
            "fn f() { std::thread::scope(|_| ()); }",
            "std::thread::scope",
        ),
        (
            "fn f() { let _ = std::fs::rename(\"a\", \"b\"); }",
            "std::fs::rename",
        ),
        (
            "#[cfg(not(test))] fn f() { let _ = std::env::args(); }",
            "std::env::args",
        ),
        (
            "#[cfg(any(test, x))] fn f() { let _ = std::env::args(); }",
            "std::env::args",
        ),
        // #261 ruling 3: code from outside `src/**/*.rs` is not read, so
        // pulling it in fails, whatever it holds. Not followed.
        ("#[path = \"../other.rs\"] mod other;", "#[path]"),
        ("mod m { #[path = \"x.rs\"] mod x; }", "#[path]"),
        ("include!(\"../other.rs\");", "include!"),
        ("fn f() { std::include!(\"x.rs\"); }", "include!"),
        ("const T: &str = include_str!(\"x.txt\");", "include_str!"),
        (
            "static B: &[u8] = include_bytes!(\"x.bin\");",
            "include_bytes!",
        ),
        (
            "const T: &str = core::include_str!(\"x.txt\");",
            "include_str!",
        ),
    ] {
        let found = found_in(source);
        assert!(
            found.iter().any(|p| p == path),
            "{source}: found {found:?}, not `{path}`"
        );
    }
    for source in [
        "use std::time::Duration; fn f(_: Duration) {}",
        "use std::fmt::Write; fn f(s: &mut String) { let _ = write!(s, \"x\"); }",
        "use std::collections::HashMap; fn f() -> HashMap<u8, u8> { HashMap::new() }",
        "fn f() { let fs = 1; let _ = fs + 1; }",
        "use super::*;",
        "mod tests { use crate::x::*; }",
        "#[cfg(test)] mod tests { fn f() { let _ = std::time::Instant::now(); } }",
    ] {
        assert_eq!(found_in(source), Vec::<String>::new(), "{source}");
    }
}
