//! `cargo xtask check-fuzz [--root <dir>]` (TRU-003, invariant I6; rulings
//! on #232): every type that implements `callgate_proto::UntrustedParser`
//! has a fuzz target, and every target says what it fuzzes.
//!
//! - **Marked types:** each `impl … UntrustedParser… for T` in the Rust files
//!   of `crates/*/src`, read with `syn`, so the trait's name in a comment, a
//!   string or another trait does not count. Items inside modules and
//!   function bodies are read too. A marked type is named
//!   `<crate>::<Type>`: `<crate>` is the crate the `impl` is in, as Rust
//!   names it (its package name with `-` as `_`), and `<Type>` is the last
//!   segment of the implementing type's path. So a type of another crate,
//!   marked in a crate, is named after the crate that marks it.
//! - **Targets:** each `fuzz/fuzz_targets/*.rs` starts with one or more
//!   `//! fuzzes: <crate>::<Type>` lines, among its leading `//!` lines.
//!
//! It fails (exit 1) for a marked type that no target names, a target that
//! names no marked type, and a target with no `fuzzes:` line, so the map
//! from types to targets is exact both ways. In a tree with a
//! `fuzz/Cargo.toml` (the workspace; the test fixtures have none), it also
//! fails for a target there that the nightly workflow's matrix
//! (`.github/workflows/nightly.yml`, the `target:` list under `matrix:`)
//! does not run, and for a matrix entry that is no target (F2c of the
//! re-review of #338): the box's nightly runner reads `cargo fuzz list`, but
//! that matrix is written by hand. It exits 2 when it cannot read the tree,
//! the workflow included.
//!
//! It also fails for any place the trait's name is written that it cannot
//! read as one of three things (ruling 3 on #253): the trait's definition,
//! a `use` of it that does not rename it (`as _` is allowed), or the trait
//! of an `impl` it recorded. Every token stream of the source is scanned
//! for the identifier, macro bodies and invocations included, and comments
//! and strings not. So a mark inside `macro_rules!`, a supertrait bound, a
//! re-export or an import under another name, or a type alias fails,
//! naming its `file:line`, instead of hiding a mark. Marks are plain
//! `impl`s. And since only `crates/*/src` is read, a `#[path]` attribute
//! (in a `cfg_attr` too) and `include!` (bare, or under `std`, `core` or
//! `alloc`), which bring in a file the walk never reads, fail as well, at
//! their `file:line`. So does a macro body that writes any of these from a
//! metavariable (R3.1 on #253): an `impl` (`$x` anywhere in its header, the
//! trait or the type), a `mod` (`mod $x`), an attribute (`#[$x]`,
//! `#![$x]`, in a `cfg_attr` too) or a macro call (`$x!`).
//!
//! What it guards against: our own code forgetting a fuzz target for a
//! parser of untrusted input. It is not a boundary against code written to
//! hide a mark. A mark built by a proc macro, or from a string, is out of
//! its reach, and code review covers it; a workspace proc-macro crate that
//! names `UntrustedParser` fails the token scan like any other code.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use proc_macro2::{LineColumn, TokenStream, TokenTree};
use syn::visit::Visit;
use toml::de::{DeTable, DeValue};

/// The marker trait's name, the last segment of its path in an `impl`.
const TRAIT: &str = "UntrustedParser";

/// How a target's line saying what it fuzzes starts.
const FUZZES: &str = "//! fuzzes:";

/// The workflow whose matrix must run every fuzz target.
const NIGHTLY: &str = ".github/workflows/nightly.yml";

/// `cargo xtask check-fuzz`, on the tree at `root`.
pub fn check(root: &Path) -> ExitCode {
    match problems(root) {
        Ok(problems) if problems.is_empty() => ExitCode::SUCCESS,
        Ok(problems) => {
            for problem in &problems {
                eprintln!("check-fuzz: {problem}");
            }
            eprintln!(
                "check-fuzz: {} problem(s); see testing.md, \"Fuzzing\"",
                problems.len()
            );
            ExitCode::FAILURE
        }
        Err(message) => {
            eprintln!("check-fuzz: error: {message}");
            ExitCode::from(2)
        }
    }
}

/// What is wrong with the marks and the targets at `root`; `Err` when the
/// tree cannot be read.
fn problems(root: &Path) -> Result<Vec<String>, String> {
    let (marks, mut problems) = marks(root)?;
    let targets = targets(root)?;
    let fuzzed: BTreeSet<&str> = targets
        .iter()
        .flat_map(|target| target.fuzzes.iter().map(String::as_str))
        .collect();
    for (name, files) in &marks {
        if !fuzzed.contains(name.as_str()) {
            problems.push(format!(
                "`{name}` implements `{TRAIT}` ({}), but no fuzz target says \
                 `{FUZZES} {name}`",
                files.join(", ")
            ));
        }
    }
    for target in &targets {
        if target.fuzzes.is_empty() && target.malformed.is_empty() {
            problems.push(format!(
                "{} has no `{FUZZES} <crate>::<Type>` line saying what it fuzzes",
                target.file
            ));
        }
        for line in &target.malformed {
            problems.push(format!(
                "{} has a `fuzzes:` line that is not `<crate>::<Type>`: `{line}`",
                target.file
            ));
        }
        for name in &target.fuzzes {
            if !marks.contains_key(name) {
                problems.push(format!(
                    "{} says it fuzzes `{name}`, which no crate marks as `{TRAIT}`",
                    target.file
                ));
            }
        }
    }
    let read = |path: PathBuf| {
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))
    };
    let manifest = root.join("fuzz").join("Cargo.toml");
    if manifest.exists() {
        let bins = fuzz_bins(&read(manifest)?)?;
        let matrix = matrix_targets(&read(root.join(NIGHTLY))?)?;
        problems.extend(matrix_problems(&bins, &matrix));
    }
    if problems.is_empty() {
        println!(
            "check-fuzz: {} marked types, each fuzzed; {} targets, each naming what it fuzzes \
             and each in the nightly matrix",
            marks.len(),
            targets.len()
        );
    }
    Ok(problems)
}

/// The `[[bin]]` names of `fuzz/Cargo.toml`: its fuzz targets.
fn fuzz_bins(text: &str) -> Result<Vec<String>, String> {
    let manifest = DeTable::parse(text).map_err(|e| format!("fuzz/Cargo.toml is not TOML: {e}"))?;
    let Some(DeValue::Array(bins)) = manifest.get_ref().get("bin").map(|v| v.get_ref()) else {
        return Err("fuzz/Cargo.toml has no [[bin]]".to_owned());
    };
    bins.iter()
        .map(|bin| match bin.get_ref() {
            DeValue::Table(bin) => match bin.get("name").map(|v| v.get_ref()) {
                Some(DeValue::String(name)) => Ok(name.to_string()),
                _ => Err("a [[bin]] of fuzz/Cargo.toml has no name".to_owned()),
            },
            _ => Err("fuzz/Cargo.toml's bin is not an array of tables".to_owned()),
        })
        .collect()
}

/// The `target:` list under `matrix:` in the nightly workflow: the `- name`
/// lines indented under it, comments and blank lines skipped, up to the
/// first line indented no deeper than `target:`. Read as text: the file is
/// ours, and anything else in that place is refused, never skipped.
fn matrix_targets(text: &str) -> Result<Vec<String>, String> {
    let indent = |line: &str| line.len() - line.trim_start().len();
    let lines: Vec<&str> = text.lines().collect();
    let matrix = lines
        .iter()
        .position(|l| l.trim() == "matrix:")
        .ok_or_else(|| format!("{NIGHTLY} has no `matrix:`"))?;
    let (at, key) = lines
        .iter()
        .enumerate()
        .skip(matrix + 1)
        .find(|(_, l)| l.trim() == "target:")
        .ok_or_else(|| format!("{NIGHTLY} has no `target:` list under `matrix:`"))?;
    let mut targets = Vec::new();
    for line in &lines[at + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if indent(line) <= indent(key) {
            break;
        }
        let Some(name) = trimmed.strip_prefix("- ").map(str::trim) else {
            return Err(format!(
                "{NIGHTLY}: `{trimmed}` in the target list is not `- <name>`"
            ));
        };
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!(
                "{NIGHTLY}: `{name}` in the target list is not a target name"
            ));
        }
        targets.push(name.to_owned());
    }
    if targets.is_empty() {
        return Err(format!(
            "{NIGHTLY}: the `target:` list under `matrix:` is empty"
        ));
    }
    Ok(targets)
}

/// A problem for each fuzz target the matrix does not run, and for each
/// matrix entry that is no fuzz target.
fn matrix_problems(bins: &[String], matrix: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    for bin in bins {
        if !matrix.contains(bin) {
            problems.push(format!(
                "fuzz target `{bin}` (fuzz/Cargo.toml) is not in {NIGHTLY}'s matrix, so the \
                 nightly run never fuzzes it"
            ));
        }
    }
    for entry in matrix {
        if !bins.contains(entry) {
            problems.push(format!(
                "{NIGHTLY}'s matrix runs `{entry}`, which is no target in fuzz/Cargo.toml"
            ));
        }
    }
    problems
}

/// Every marked type under `root/crates`, by name, with the files that
/// mark it; and a problem for each mark on a type with no path to name it
/// by.
type Marks = BTreeMap<String, Vec<String>>;

fn marks(root: &Path) -> Result<(Marks, Vec<String>), String> {
    let crates = root.join("crates");
    let mut dirs: Vec<PathBuf> = fs::read_dir(&crates)
        .map_err(|e| format!("cannot read {}: {e}", crates.display()))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|dir| dir.join("Cargo.toml").is_file())
        .collect();
    dirs.sort();
    let mut marks = Marks::new();
    let mut problems = Vec::new();
    for dir in dirs {
        let krate = crate_name(&dir.join("Cargo.toml"))?.replace('-', "_");
        let mut files = Vec::new();
        rust_files(&dir.join("src"), &mut files)?;
        files.sort();
        for file in files {
            let shown = shown(root, &file);
            let text = fs::read_to_string(&file)
                .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            let syntax =
                syn::parse_file(&text).map_err(|e| format!("cannot parse {shown} as Rust: {e}"))?;
            let mut found = Found::default();
            found.visit_file(&syntax);
            let tokens: TokenStream = text
                .parse()
                .map_err(|e| format!("cannot read {shown}'s tokens: {e}"))?;
            for (at, what) in elsewhere(&tokens) {
                problems.push(format!("{shown}:{}: {what}", at.line));
            }
            for at in unread(&tokens, &found.read) {
                problems.push(format!(
                    "{shown}:{}: `{TRAIT}` is written where check-fuzz cannot tell whether \
                     it marks a type (a macro body, a bound, an alias, a re-export under \
                     another name); write marks as plain `impl {TRAIT} for <Type>` items and \
                     name the trait only there, in its definition and in plain `use`s",
                    at.line
                ));
            }
            for ty in found.types {
                marks
                    .entry(format!("{krate}::{ty}"))
                    .or_default()
                    .push(shown.clone());
            }
            for ty in found.unnamed {
                problems.push(format!(
                    "{shown} marks `{ty}` as `{TRAIT}`, which has no type path to name it by; \
                     mark the type it stands for"
                ));
            }
            for alias in found.renamed {
                problems.push(format!(
                    "{shown} imports `{TRAIT}` as `{alias}`: check-fuzz finds marks by the \
                     trait's own name, so a mark through `{alias}` would go unseen; import it \
                     as `{TRAIT}`"
                ));
            }
        }
    }
    for files in marks.values_mut() {
        files.dedup();
    }
    Ok((marks, problems))
}

/// The marks in one file.
#[derive(Default)]
struct Found {
    /// The last segment of each marked type's path.
    types: Vec<String>,
    /// Marked types that are not a path (a reference, a tuple, ...).
    unnamed: Vec<String>,
    /// The names a `use` gives the trait in place of its own.
    renamed: Vec<String>,
    /// Where the trait's name is written in a way the visitor read: its
    /// definition, a `use` (renaming ones are reported as `renamed`) and
    /// the trait of an `impl`.
    read: BTreeSet<(usize, usize)>,
}

impl Found {
    fn read_at(&mut self, ident: &proc_macro2::Ident) {
        let at = ident.span().start();
        self.read.insert((at.line, at.column));
    }
}

/// Whether `ident` is the trait's name, written plain or raw (`r#…`).
fn is_trait(ident: &proc_macro2::Ident) -> bool {
    unraw(ident) == TRAIT
}

/// A `#[path]` attribute, as [`elsewhere`] reports it.
const ELSEWHERE_PATH: &str = "a `#[path]` attribute makes a module of a file check-fuzz never \
                              reads, so a mark in it would go unseen; keep each module in its \
                              own file under `src/`, at its default path";
/// `include!`, as [`elsewhere`] reports it.
const ELSEWHERE_INCLUDE: &str = "`include!` brings in a file check-fuzz never reads as Rust, so \
                                 a mark in it would go unseen; write the code in the module";
/// `#[$x]` in a macro body, as [`elsewhere`] reports it.
const WRITTEN_ATTRIBUTE: &str = "a macro writes an attribute from a metavariable (`#[$x]`), \
                                 which could be a `#[path]` check-fuzz never sees; write the \
                                 attribute itself in the macro";
/// `impl` with `$x` in its header, in a macro body, as [`elsewhere`]
/// reports it.
const WRITTEN_IMPL: &str = "a macro writes an `impl` from a metavariable (`impl $x for ..` or \
                            `impl .. for $x`), which could be a mark check-fuzz never sees; \
                            write the impl itself, outside the macro";
/// `mod $x` in a macro body, as [`elsewhere`] reports it.
const WRITTEN_MOD: &str = "a macro writes a `mod` from a metavariable (`mod $x`), whose file \
                           check-fuzz cannot tell; declare the module itself";
/// `$x!` in a macro body, as [`elsewhere`] reports it.
const WRITTEN_CALL: &str = "a macro calls a macro it is given by name (`$x!`), which could be \
                            `include!` check-fuzz never sees; call the macro by its own name";

/// Where `tokens`, at any depth, bring in a file of source the walk does
/// not read: a `#[path]` attribute, also inside `cfg_attr`, and `include!`
/// (ruling 3 on #253). Each with its place and what it is, in order.
fn elsewhere(tokens: &TokenStream) -> Vec<(LineColumn, &'static str)> {
    let mut out = Vec::new();
    let mut stack = vec![tokens.clone()];
    while let Some(stream) = stack.pop() {
        let trees: Vec<TokenTree> = stream.into_iter().collect();
        for (at, tree) in trees.iter().enumerate() {
            match tree {
                TokenTree::Punct(hash) if hash.as_char() == '#' => {
                    // `#[…]`, or an inner `#![…]`.
                    let group = match (trees.get(at + 1), trees.get(at + 2)) {
                        (Some(TokenTree::Group(group)), _) => Some(group),
                        (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(group)))
                            if bang.as_char() == '!' =>
                        {
                            Some(group)
                        }
                        _ => None,
                    };
                    if let Some(group) = group
                        && group.delimiter() == proc_macro2::Delimiter::Bracket
                    {
                        if sets_path(&group.stream()) {
                            out.push((hash.span().start(), ELSEWHERE_PATH));
                        } else if from_variable(&group.stream()) {
                            out.push((hash.span().start(), WRITTEN_ATTRIBUTE));
                        }
                    }
                }
                // `impl` whose header (up to its body) a macro fills in from a
                // metavariable, and `mod $x` (R3.1 on #253).
                TokenTree::Ident(ident)
                    if unraw(ident) == "impl" && header_has_variable(&trees[at + 1..]) =>
                {
                    out.push((ident.span().start(), WRITTEN_IMPL));
                }
                TokenTree::Ident(ident)
                    if unraw(ident) == "mod"
                        && matches!(trees.get(at + 1), Some(TokenTree::Punct(dollar)) if dollar.as_char() == '$') =>
                {
                    out.push((ident.span().start(), WRITTEN_MOD));
                }
                TokenTree::Ident(ident)
                    if unraw(ident) == "include"
                        && matches!(trees.get(at + 1), Some(TokenTree::Punct(bang)) if bang.as_char() == '!') =>
                {
                    out.push((ident.span().start(), ELSEWHERE_INCLUDE));
                }
                // `$x!`: a macro body calling a macro it is passed by name,
                // which could be `include` (ruling 3 on #253).
                TokenTree::Punct(dollar)
                    if dollar.as_char() == '$'
                        && matches!(trees.get(at + 1), Some(TokenTree::Ident(_)))
                        && matches!(trees.get(at + 2), Some(TokenTree::Punct(bang)) if bang.as_char() == '!') =>
                {
                    out.push((dollar.span().start(), WRITTEN_CALL));
                }
                TokenTree::Group(group) => stack.push(group.stream()),
                _ => {}
            }
        }
    }
    out.sort_by_key(|(at, _)| (at.line, at.column));
    out
}

/// Whether an `impl` header, the tokens after `impl` up to its body (a
/// brace group) or a `;`, holds a metavariable (`$x`) at any depth.
fn header_has_variable(after: &[TokenTree]) -> bool {
    fn holds(stream: TokenStream) -> bool {
        stream.into_iter().any(|tree| match tree {
            TokenTree::Punct(p) => p.as_char() == '$',
            TokenTree::Group(group) => holds(group.stream()),
            _ => false,
        })
    }
    for tree in after {
        match tree {
            TokenTree::Group(group) if group.delimiter() == proc_macro2::Delimiter::Brace => {
                return false;
            }
            TokenTree::Punct(p) if p.as_char() == ';' => return false,
            TokenTree::Punct(p) if p.as_char() == '$' => return true,
            TokenTree::Group(group) if holds(group.stream()) => return true,
            _ => {}
        }
    }
    false
}

/// Whether an attribute's tokens are a metavariable a macro fills in
/// (`$x`), or a `cfg_attr` (at any depth) whose attributes are: the
/// attribute it writes could be `#[path]`.
fn from_variable(attribute: &TokenStream) -> bool {
    let trees: Vec<TokenTree> = attribute.clone().into_iter().collect();
    match trees.first() {
        Some(TokenTree::Punct(dollar)) if dollar.as_char() == '$' => true,
        Some(TokenTree::Ident(ident)) if unraw(ident) == "cfg_attr" => {
            let Some(TokenTree::Group(list)) = trees.get(1) else {
                return false;
            };
            let inner: Vec<TokenTree> = list.stream().into_iter().collect();
            inner
                .split(|tree| matches!(tree, TokenTree::Punct(p) if p.as_char() == ','))
                .skip(1)
                .any(|part| from_variable(&part.iter().cloned().collect()))
        }
        _ => false,
    }
}

/// Whether an attribute's tokens set a module's path: `path = …`, or a
/// `cfg_attr` (at any depth) whose attributes do.
fn sets_path(attribute: &TokenStream) -> bool {
    let trees: Vec<TokenTree> = attribute.clone().into_iter().collect();
    match trees.first() {
        Some(TokenTree::Ident(ident)) if unraw(ident) == "path" => true,
        Some(TokenTree::Ident(ident)) if unraw(ident) == "cfg_attr" => {
            let Some(TokenTree::Group(list)) = trees.get(1) else {
                return false;
            };
            // `cfg_attr(<predicate>, <attribute>, …)`: each attribute after
            // a top-level comma.
            let inner: Vec<TokenTree> = list.stream().into_iter().collect();
            inner
                .split(|tree| matches!(tree, TokenTree::Punct(p) if p.as_char() == ','))
                .skip(1)
                .any(|part| sets_path(&part.iter().cloned().collect()))
        }
        _ => false,
    }
}

/// `ident`'s name without a raw `r#`.
fn unraw(ident: &proc_macro2::Ident) -> String {
    let name = ident.to_string();
    name.strip_prefix("r#").map(str::to_owned).unwrap_or(name)
}

/// Where `tokens` write the trait's name as an identifier, at any depth,
/// other than the places in `read`, in order.
fn unread(tokens: &TokenStream, read: &BTreeSet<(usize, usize)>) -> Vec<LineColumn> {
    let mut out = Vec::new();
    let mut stack = vec![tokens.clone()];
    while let Some(stream) = stack.pop() {
        for tree in stream {
            match tree {
                TokenTree::Ident(ident) if is_trait(&ident) => {
                    let at = ident.span().start();
                    if !read.contains(&(at.line, at.column)) {
                        out.push(at);
                    }
                }
                TokenTree::Group(group) => stack.push(group.stream()),
                _ => {}
            }
        }
    }
    out.sort_by_key(|at| (at.line, at.column));
    out
}

impl<'ast> Visit<'ast> for Found {
    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let marks = item.trait_.as_ref().is_some_and(|(negative, path, _)| {
            negative.is_none()
                && path
                    .segments
                    .last()
                    .is_some_and(|segment| segment.ident == TRAIT)
        });
        if marks
            && let Some((_, path, _)) = &item.trait_
            && let Some(last) = path.segments.last()
        {
            self.read_at(&last.ident);
        }
        if marks {
            match &*item.self_ty {
                syn::Type::Path(path) if path.qself.is_none() => {
                    if let Some(last) = path.path.segments.last() {
                        self.types.push(last.ident.to_string());
                    }
                }
                other => self.unnamed.push(type_text(other)),
            }
        }
        syn::visit::visit_item_impl(self, item);
    }

    fn visit_use_rename(&mut self, rename: &'ast syn::UseRename) {
        // `as _` imports the trait for its methods only, and cannot mark.
        if rename.ident == TRAIT {
            self.read_at(&rename.ident);
            if rename.rename != "_" {
                self.renamed.push(rename.rename.to_string());
            }
        }
        syn::visit::visit_use_rename(self, rename);
    }

    fn visit_use_name(&mut self, name: &'ast syn::UseName) {
        if name.ident == TRAIT {
            self.read_at(&name.ident);
        }
        syn::visit::visit_use_name(self, name);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        // The definition, not a bound: a supertrait's name is not read.
        if item.ident == TRAIT {
            self.read_at(&item.ident);
        }
        syn::visit::visit_item_trait(self, item);
    }
}

/// A short description of a type no path names.
fn type_text(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Reference(_) => "a reference".into(),
        syn::Type::Tuple(_) => "a tuple".into(),
        syn::Type::Slice(_) => "a slice".into(),
        syn::Type::Array(_) => "an array".into(),
        _ => "a type".into(),
    }
}

/// One fuzz target and what its leading lines say it fuzzes.
struct Target {
    /// Its path from the root.
    file: String,
    fuzzes: Vec<String>,
    /// `fuzzes:` lines whose value is not `<crate>::<Type>`.
    malformed: Vec<String>,
}

fn targets(root: &Path) -> Result<Vec<Target>, String> {
    let dir = root.join("fuzz").join("fuzz_targets");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && path.extension().is_some_and(|e| e == "rs"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|file| {
            let text = fs::read_to_string(&file)
                .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            let mut target = Target {
                file: shown(root, &file),
                fuzzes: Vec::new(),
                malformed: Vec::new(),
            };
            for line in text
                .lines()
                .map(str::trim)
                .take_while(|l| l.starts_with("//!"))
            {
                let Some(name) = line.strip_prefix(FUZZES).map(str::trim) else {
                    continue;
                };
                if is_type_name(name) {
                    target.fuzzes.push(name.to_owned());
                } else {
                    target.malformed.push(line.to_owned());
                }
            }
            Ok(target)
        })
        .collect()
}

/// Whether `name` is `<crate>::<Type>`, both Rust identifiers.
fn is_type_name(name: &str) -> bool {
    let identifier = |part: &str| {
        part.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    name.split_once("::")
        .is_some_and(|(krate, ty)| identifier(krate) && identifier(ty))
}

/// The package name in the manifest at `path`.
fn crate_name(path: &Path) -> Result<String, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let manifest =
        DeTable::parse(&text).map_err(|e| format!("{} is not TOML: {e}", path.display()))?;
    let package = match manifest.get_ref().get("package").map(|v| v.get_ref()) {
        Some(DeValue::Table(package)) => package,
        _ => return Err(format!("{} has no [package]", path.display())),
    };
    match package.get("name").map(|v| v.get_ref()) {
        Some(DeValue::String(name)) => Ok(name.to_string()),
        _ => Err(format!("{} has no package name", path.display())),
    }
}

/// Every `.rs` file under `dir`, recursively.
fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, files)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    Ok(())
}

/// `path` from `root`, for messages.
fn shown(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(source: &str) -> Found {
        let mut found = Found::default();
        found.visit_file(&syn::parse_file(source).expect("Rust"));
        found
    }

    #[test]
    fn tru_003_marks_are_read_as_rust_not_as_text() {
        let found = found(
            "impl callgate_proto::UntrustedParser for A {}\n\
             impl UntrustedParser<Peer> for rmcp::model::B {}\n\
             impl<'a> UntrustedParser for C<'a> {}\n\
             mod inner { impl super::UntrustedParser for D {} }\n\
             fn f() { impl UntrustedParser for E {} }\n\
             impl !UntrustedParser for F {}\n\
             impl TrustedParser for G {}\n\
             // impl UntrustedParser for H {}\n\
             const I: &str = \"impl UntrustedParser for I {}\";\n\
             impl UntrustedParser for &str {}\n\
             use callgate_proto::UntrustedParser as Untrusted;\n\
             use callgate_proto::{UntrustedParser as _, Other as UntrustedParser2};\n",
        );
        assert_eq!(found.types, ["A", "B", "C", "D", "E"]);
        assert_eq!(found.unnamed, ["a reference"]);
        assert_eq!(found.renamed, ["Untrusted"]);
    }

    /// The lines of `source` where the trait's name is written in a way
    /// the visitor did not read.
    fn unread_lines(source: &str) -> Vec<usize> {
        let found = found(source);
        let tokens: TokenStream = source.parse().expect("tokens");
        unread(&tokens, &found.read)
            .into_iter()
            .map(|at| at.line)
            .collect()
    }

    /// Ruling 3 on #253: every place the trait's name is written is read,
    /// or fails. Comments, doc comments and strings do not count.
    #[test]
    fn tru_003_every_place_the_trait_is_named_is_read_or_refused() {
        let read = "pub trait UntrustedParser<Site: ?Sized = ()> {}\n\
                    use callgate_proto::UntrustedParser;\n\
                    use callgate_proto::{Other, UntrustedParser as _};\n\
                    impl callgate_proto::UntrustedParser for A {}\n\
                    impl UntrustedParser<Peer> for B {}\n\
                    /// A doc line naming UntrustedParser.\n\
                    // A comment naming UntrustedParser.\n\
                    const C: &str = \"UntrustedParser\";\n\
                    use callgate_proto::UntrustedParser as Renamed;\n";
        assert_eq!(unread_lines(read), Vec::<usize>::new());
        let refused = "macro_rules! mark { ($t:ty) => { impl UntrustedParser for $t {} }; }\n\
                       pub trait Alias: UntrustedParser {}\n\
                       type Dyn = dyn UntrustedParser;\n\
                       fn f<T: UntrustedParser>() {}\n\
                       impl r#UntrustedParser for D {}\n\
                       impl !UntrustedParser for E {}\n\
                       mark!(UntrustedParser);\n";
        assert_eq!(unread_lines(refused), [1, 2, 3, 4, 5, 6, 7]);
    }

    /// The lines where `source` brings in a file the walk does not read.
    fn elsewhere_lines(source: &str) -> Vec<usize> {
        let tokens: TokenStream = source.parse().expect("tokens");
        elsewhere(&tokens)
            .into_iter()
            .map(|(at, _)| at.line)
            .collect()
    }

    /// Ruling 3 on #253: a `#[path]` attribute, in a `cfg_attr` at any
    /// depth or as an inner attribute, and `include!`, under any path, are
    /// refused; other attributes and macros are not.
    #[test]
    fn tru_003_a_file_the_walk_does_not_read_is_refused() {
        let refused = "#[path = \"../hidden.rs\"] mod hidden;\n\
                       #[cfg_attr(unix, path = \"u.rs\")] mod u;\n\
                       #[cfg_attr(unix, cfg_attr(test, path = \"t.rs\"))] mod t;\n\
                       mod m { #![path = \"x\"] }\n\
                       include!(\"marks.in\");\n\
                       fn f() { std::include!(\"a.in\"); }\n\
                       const C: () = core::include!(\"b.in\");\n";
        assert_eq!(elsewhere_lines(refused), [1, 2, 3, 4, 5, 6, 7]);
        let read = "#[doc = \"path = x\"] mod a;\n\
                    #[cfg_attr(unix, derive(Debug))] struct B;\n\
                    #[serde(rename = \"path\")] struct C;\n\
                    const D: &str = include_str!(\"d.txt\");\n\
                    // include!(\"e.in\");\n\
                    fn include() {}\n";
        assert_eq!(elsewhere_lines(read), Vec::<usize>::new());
        // A macro body that could write either, from a metavariable.
        let written = "macro_rules! a { ($m:ident) => { $m!(\"x\"); }; }\n\
                       macro_rules! b { ($a:meta) => { #[$a] mod m; }; }\n\
                       macro_rules! c { ($a:meta) => { #[cfg_attr(unix, $a)] mod m; }; }\n\
                       macro_rules! d { ($a:meta) => { mod m { #![$a] } }; }\n";
        assert_eq!(elsewhere_lines(written), [1, 2, 3, 4]);
        // R3.1: an `impl` or a `mod` written from a metavariable.
        let impls = "macro_rules! i { ($tr:path) => { impl $tr for Plain {} }; }\n\
                     macro_rules! j { ($t:ty) => { impl Default for $t { fn default() -> Self { todo!() } } }; }\n\
                     macro_rules! k { ($t:ty) => { impl<T> From<($t, T)> for Plain {} }; }\n\
                     macro_rules! l { ($m:ident) => { pub mod $m; }; }\n";
        assert_eq!(elsewhere_lines(impls), [1, 2, 3, 4]);
        let fine = "macro_rules! e { ($t:ty, $($x:expr),*) => { println!(\"{}\", $t); }; }\n\
                    macro_rules! f { ($x:ident) => { #[derive(Debug)] struct $x; }; }\n\
                    macro_rules! g { () => { $crate::h!(); }; }\n\
                    impl Default for Plain { fn default() -> Self { let x = $y; x } }\n\
                    mod plain;\n";
        assert_eq!(elsewhere_lines(fine), Vec::<usize>::new());
    }

    #[test]
    fn tru_003_every_fuzz_target_is_in_the_nightly_matrix() {
        // F2c of the re-review of #338: a target missing from the matrix
        // fails, and so does a matrix entry that is no target.
        let cargo = "[package]\nname = \"f\"\n\
                     [[bin]]\nname = \"a\"\npath = \"fuzz_targets/a.rs\"\n\
                     [[bin]]\nname = \"schema_paths\"\npath = \"fuzz_targets/s.rs\"\n";
        let bins = fuzz_bins(cargo).expect("bins");
        assert_eq!(bins, ["a", "schema_paths"]);
        let nightly = |list: &str| {
            format!(
                "jobs:\n  fuzz:\n    strategy:\n      matrix:\n        # Every target.\n\
                 \x20       target:\n{list}    runs-on: ubuntu-24.04\n"
            )
        };
        let both = nightly("          - a\n\n          # a comment\n          - schema_paths\n");
        assert_eq!(
            matrix_targets(&both).expect("matrix"),
            ["a", "schema_paths"]
        );
        assert!(matrix_problems(&bins, &matrix_targets(&both).expect("matrix")).is_empty());
        let missing = matrix_targets(&nightly("          - a\n")).expect("matrix");
        let problems = matrix_problems(&bins, &missing);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("`schema_paths`"), "{problems:?}");
        let extra = matrix_targets(&nightly(
            "          - a\n          - schema_paths\n          - gone\n",
        ))
        .expect("matrix");
        let problems = matrix_problems(&bins, &extra);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("`gone`"), "{problems:?}");
        // Anything else in the list is refused, not skipped.
        for bad in [
            "          - a\n          name: x\n",
            "          - a b\n",
            "",
        ] {
            assert!(matrix_targets(&nightly(bad)).is_err(), "{bad:?}");
        }
        assert!(matrix_targets("jobs:\n  x: 1\n").is_err());
        assert!(fuzz_bins("[package]\nname = \"f\"\n").is_err());
    }

    #[test]
    fn tru_003_the_trees_nightly_matrix_runs_every_fuzz_target() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let read = |path: &str| fs::read_to_string(root.join(path)).expect(path);
        let bins = fuzz_bins(&read("fuzz/Cargo.toml")).expect("bins");
        let matrix = matrix_targets(&read(NIGHTLY)).expect("matrix");
        assert_eq!(matrix_problems(&bins, &matrix), Vec::<String>::new());
    }

    #[test]
    fn tru_003_a_fuzzes_line_names_a_crate_and_a_type() {
        assert!(is_type_name("callgate_mcp::Tally"));
        for bad in [
            "Tally",
            "callgate-mcp::Tally",
            "a::b::C",
            "::C",
            "a::",
            "a:: b",
        ] {
            assert!(!is_type_name(bad), "{bad}");
        }
    }
}
