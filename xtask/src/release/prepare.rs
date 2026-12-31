//! `release prepare <version>`: the tree of the next release. The pull
//! request, the commit and the push are made by hand.

use std::fs;
use std::path::{Path, PathBuf};

use super::{Answer, Registry, Version, git, release_tags, workspace_version};
use crate::changelog;

/// The files whose text names the workspace's version, each with how a line
/// says it (`{}` is the version). A row searches the repository for any other.
const TEXTS: [(&str, &[&str]); 5] = [
    (
        "crates/callgate/README.md",
        &["This is version {}.", "Version {} exposes"],
    ),
    ("crates/callgate-cli/README.md", &["This is version {}."]),
    ("packaging/npm/callgate/README.md", &["This is version {}."]),
    (
        "conformance/adapters/callgate/adapter.toml",
        &["\nversion = \"{}\"\n"],
    ),
    ("Cargo.toml", &["\nversion = \"{}\"\n"]),
];
const NPM: &str = "packaging/npm/callgate/package.json";
const LOCKS: [&str; 2] = ["Cargo.lock", "fuzz/Cargo.lock"];

/// Everything is read and made before anything is written, so a refusal
/// leaves the tree as it was.
pub fn run(root: &Path, version: &str, date: Option<&str>) -> Answer {
    let next = Version::parse(version)?;
    // One version for every registry: a name that one of them has no form for
    // would stop the release half way.
    for registry in [Registry::CratesIo, Registry::PyPi, Registry::Npm] {
        registry.files(version)?;
    }
    let read = |name: &str| {
        fs::read_to_string(root.join(name)).map_err(|error| format!("cannot read {name}: {error}"))
    };
    let old = workspace_version(&read("Cargo.toml")?)?;
    let last = release_tags(root)?.into_iter().chain([old.clone()]).max();
    if let Some(last) = last.filter(|last| *last >= next) {
        return Err(format!("{} is not above {}", next.text, last.text));
    }
    if !git(root, &["status", "--porcelain"])?.is_empty() {
        return Err("the tree has changes that are not committed".to_owned());
    }
    let (old, next) = (old.text.as_str(), next.text.as_str());

    let mut writes: Vec<(PathBuf, String)> = Vec::new();
    for (name, says) in TEXTS {
        let mut text = read(name)?;
        for says in says {
            let (from, to) = (says.replace("{}", old), says.replace("{}", next));
            if text.matches(&from).count() != 1 {
                return Err(format!("{name} does not say {:?} once", from.trim()));
            }
            text = text.replace(&from, &to);
        }
        if name == "Cargo.toml" {
            text = workspace_dependencies(&text, old, next)?;
        }
        writes.push((root.join(name), text));
    }
    writes.push((root.join(NPM), npm(&read(NPM)?, old, next)?));
    for name in LOCKS {
        let text = lock(&read(name)?, old, next).map_err(|why| format!("{name}: {why}"))?;
        writes.push((root.join(name), text));
    }
    let date = date.map_or_else(changelog::today_utc, str::to_owned);
    let (text, fragments) =
        changelog::released(root, next, &date).map_err(|errors| errors.join("; "))?;
    writes.push((root.join(changelog::CHANGELOG), text));

    for (path, text) in &writes {
        fs::write(path, text)
            .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    }
    for path in &fragments {
        fs::remove_file(path)
            .map_err(|error| format!("cannot delete {}: {error}", path.display()))?;
    }
    eprintln!(
        "{old} is {next} in {} files, with {} changelog fragments. Commit it, and open the \
         release's pull request.",
        writes.len(),
        fragments.len()
    );
    Ok(String::new())
}

/// `callgate… = { path = "crates/…", version = "<old>" }`, every one of them.
fn workspace_dependencies(text: &str, old: &str, next: &str) -> Result<String, String> {
    let (from, to) = (
        format!("version = \"{old}\""),
        format!("version = \"{next}\""),
    );
    let mut changed = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if line.contains("path = \"crates/") {
            if !line.contains(&from) {
                return Err(format!("Cargo.toml: {} is not at {old}", line.trim()));
            }
            changed += &line.replace(&from, &to);
        } else {
            changed += line;
        }
    }
    Ok(changed)
}

/// The root package's own version, and each platform package's.
fn npm(text: &str, old: &str, next: &str) -> Result<String, String> {
    let ours = |line: &str| {
        let line = line.trim_start();
        line.starts_with("\"version\":") || line.starts_with("\"@shahriar-labs/callgate-")
    };
    let from = format!(": \"{old}\"");
    let mut changed = String::with_capacity(text.len());
    let mut count = 0;
    for line in text.split_inclusive('\n') {
        if ours(line) {
            if !line.contains(&from) {
                return Err(format!("{NPM}: {} is not at {old}", line.trim()));
            }
            count += 1;
            changed += &line.replace(&from, &format!(": \"{next}\""));
        } else {
            changed += line;
        }
    }
    if count == 0 {
        return Err(format!("{NPM} has no version"));
    }
    Ok(changed)
}

/// A lock file's packages with no `source` are the workspace's own.
fn lock(text: &str, old: &str, next: &str) -> Result<String, String> {
    const START: &str = "[[package]]\n";
    let from = format!("version = \"{old}\"\n");
    let mut count = 0;
    let entries: Vec<String> = text
        .split(START)
        .map(|entry| {
            if entry.contains("\nsource = ") || !entry.contains(&from) {
                return entry.to_owned();
            }
            count += 1;
            entry.replace(&from, &format!("version = \"{next}\"\n"))
        })
        .collect();
    if count == 0 {
        return Err(format!("no package of ours is at {old}"));
    }
    Ok(entries.join(START))
}
