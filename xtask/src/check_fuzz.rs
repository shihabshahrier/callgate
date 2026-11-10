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
//! from types to targets is exact both ways. It exits 2 when it cannot read
//! the tree.
//!
//! The trait is found by its name, so a `use` that renames it (`use
//! callgate_proto::UntrustedParser as Untrusted;`) fails the check too: a
//! mark through the new name would go unseen. A mark that a macro expands
//! to is not seen either, since macro bodies are not expanded: write marks
//! as plain `impl`s.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use syn::visit::Visit;
use toml::de::{DeTable, DeValue};

/// The marker trait's name, the last segment of its path in an `impl`.
const TRAIT: &str = "UntrustedParser";

/// How a target's line saying what it fuzzes starts.
const FUZZES: &str = "//! fuzzes:";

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
    if problems.is_empty() {
        println!(
            "check-fuzz: {} marked types, each fuzzed; {} targets, each naming what it fuzzes",
            marks.len(),
            targets.len()
        );
    }
    Ok(problems)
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
        if rename.ident == TRAIT && rename.rename != "_" {
            self.renamed.push(rename.rename.to_string());
        }
        syn::visit::visit_use_rename(self, rename);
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
