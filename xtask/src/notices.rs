//! `cargo xtask package notices [--check]` (#451, criteria 2 and 3):
//! `THIRD-PARTY-NOTICES`, the license of every third-party crate the shipped
//! binaries contain, with each license's text from the crate's own files.
//!
//! The rulings on #451 (issuecomment-8087495327):
//! - one file for everything we ship, at the repository root, in a fixed
//!   order (crate name, then version);
//! - the closure of the shipped binaries over every release target, without
//!   build and dev dependencies;
//! - each text from the crate's own packaged files, or from a clarification
//!   in `about.toml` that names the file and its sha256; never a canonical
//!   text filled in by a tool, never a text fetched from a service;
//! - for a choice, one order (`about.toml`'s `accepted`) decides for every
//!   crate, and the file says which license each crate is taken under;
//! - the generator accepts what `deny.toml` allows.
//!
//! The answer 8098896493 on #451 adds: a file that holds no license text
//! never counts as one, and a crate named in `about.toml` may be taken under
//! Apache-2.0 with no text of its own (dunce), pointed to the Apache-2.0 text
//! the file prints for the other crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use toml::de::{DeTable, DeValue};

// --- which license a crate is taken under ---------------------------------------------------

/// An SPDX license expression, as a crate's `license` writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Expression {
    /// One license, with its exception if it has one:
    /// `Apache-2.0 WITH LLVM-exception`.
    License(String),
    And(Vec<Expression>),
    Or(Vec<Expression>),
}

/// The tokens of an expression: `(`, `)`, `AND`, `OR`, `WITH` and license
/// identifiers. A `/` is an `OR`, as old crates write `MIT/Apache-2.0`.
fn tokens(expression: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    for c in expression.chars() {
        if c.is_whitespace() || matches!(c, '(' | ')' | '/') {
            if !word.is_empty() {
                tokens.push(std::mem::take(&mut word));
            }
            match c {
                '(' | ')' => tokens.push(c.to_string()),
                '/' => tokens.push("OR".to_owned()),
                _ => {}
            }
        } else {
            word.push(c);
        }
    }
    if !word.is_empty() {
        tokens.push(word);
    }
    tokens
}

/// Parses `expression`: `OR` binds loosest, then `AND`, then `WITH`.
fn parse(expression: &str) -> Result<Expression, String> {
    fn or(tokens: &[String], at: &mut usize) -> Result<Expression, String> {
        let mut terms = vec![and(tokens, at)?];
        while tokens.get(*at).is_some_and(|t| t == "OR") {
            *at += 1;
            terms.push(and(tokens, at)?);
        }
        Ok(if terms.len() == 1 {
            terms.remove(0)
        } else {
            Expression::Or(terms)
        })
    }
    fn and(tokens: &[String], at: &mut usize) -> Result<Expression, String> {
        let mut terms = vec![primary(tokens, at)?];
        while tokens.get(*at).is_some_and(|t| t == "AND") {
            *at += 1;
            terms.push(primary(tokens, at)?);
        }
        Ok(if terms.len() == 1 {
            terms.remove(0)
        } else {
            Expression::And(terms)
        })
    }
    fn primary(tokens: &[String], at: &mut usize) -> Result<Expression, String> {
        let token = tokens
            .get(*at)
            .ok_or("it ends where a license is expected")?;
        *at += 1;
        if token == "(" {
            let inner = or(tokens, at)?;
            if tokens.get(*at).map(String::as_str) != Some(")") {
                return Err("a `(` is not closed".to_owned());
            }
            *at += 1;
            return Ok(inner);
        }
        if matches!(token.as_str(), ")" | "AND" | "OR" | "WITH") {
            return Err(format!("`{token}` stands where a license is expected"));
        }
        let mut license = token.clone();
        if tokens.get(*at).is_some_and(|t| t == "WITH") {
            let exception = tokens
                .get(*at + 1)
                .filter(|t| !matches!(t.as_str(), "(" | ")" | "AND" | "OR" | "WITH"))
                .ok_or("a `WITH` has no exception after it")?;
            license = format!("{license} WITH {exception}");
            *at += 2;
        }
        Ok(Expression::License(license))
    }
    let tokens = tokens(expression);
    let mut at = 0;
    let parsed = or(&tokens, &mut at)
        .map_err(|e| format!("`{expression}` is not an SPDX expression: {e}"))?;
    if at != tokens.len() {
        return Err(format!(
            "`{expression}` is not an SPDX expression: `{}` follows a whole expression",
            tokens[at]
        ));
    }
    Ok(parsed)
}

/// The licenses `expression` is taken under with `accepted` as the order
/// that decides every choice, and the place in that order of the least
/// preferred of them; or the licenses that kept it from being accepted.
fn take(expression: &Expression, accepted: &[&str]) -> Result<(Vec<String>, usize), Vec<String>> {
    match expression {
        Expression::License(license) => accepted
            .iter()
            .position(|a| a == license)
            .map(|rank| (vec![license.clone()], rank))
            .ok_or_else(|| vec![license.clone()]),
        Expression::And(terms) => {
            let mut taken: Vec<String> = Vec::new();
            let mut worst = 0;
            let mut refused: Vec<String> = Vec::new();
            for term in terms {
                match take(term, accepted) {
                    Ok((licenses, rank)) => {
                        worst = worst.max(rank);
                        for license in licenses {
                            if !taken.contains(&license) {
                                taken.push(license);
                            }
                        }
                    }
                    Err(licenses) => refused.extend(licenses),
                }
            }
            if refused.is_empty() {
                Ok((taken, worst))
            } else {
                Err(refused)
            }
        }
        Expression::Or(terms) => {
            let mut best: Option<(Vec<String>, usize)> = None;
            let mut refused: Vec<String> = Vec::new();
            for term in terms {
                match take(term, accepted) {
                    // The first written wins a tie.
                    Ok(choice) if best.as_ref().is_none_or(|b| choice.1 < b.1) => {
                        best = Some(choice);
                    }
                    Ok(_) => {}
                    Err(licenses) => refused.extend(licenses),
                }
            }
            best.ok_or(refused)
        }
    }
}

/// #451, criterion 3: the license a crate whose `license` is `expression`
/// is taken under, with `accepted` as the one order that decides every
/// choice (`about.toml`'s `accepted`): for an `OR`, the term whose least
/// preferred license comes first in that order (the first written, on a
/// tie); for an `AND`, every term, as written, joined by ` AND `. An
/// expression no accepted license satisfies is an error naming it and the
/// licenses that are not accepted.
pub(crate) fn taken_under(expression: &str, accepted: &[&str]) -> Result<String, String> {
    let parsed = parse(expression)?;
    take(&parsed, accepted)
        .map(|(licenses, _)| licenses.join(" AND "))
        .map_err(|refused| {
            let mut refused = refused;
            refused.dedup();
            format!(
                "its license `{expression}` is not accepted: {} {} not in about.toml's accepted list",
                refused.join(", "),
                if refused.len() == 1 { "is" } else { "are" }
            )
        })
}

// --- the index of THIRD-PARTY-NOTICES -------------------------------------------------------

/// The index line of a crate: `<name> <version>, under <license>`.
pub(crate) fn index_line(name: &str, version: &str, license: &str) -> String {
    format!("{name} {version}, under {license}")
}

/// The `(name, version)` of each index line of `notices`, in its order.
/// An index line is `<name> <version>, under <license>`: a crate name, a
/// version that starts with a digit, and a license.
fn index_entries(notices: &str) -> Vec<(String, String)> {
    notices
        .lines()
        .filter_map(|line| {
            let (krate, license) = line.split_once(", under ")?;
            let (name, version) = krate.split_once(' ')?;
            let name_ok = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            let version_ok = version.starts_with(|c: char| c.is_ascii_digit())
                && !version.contains(char::is_whitespace);
            (name_ok && version_ok && !license.trim().is_empty())
                .then(|| (name.to_owned(), version.to_owned()))
        })
        .collect()
}

/// #451, criterion 2: what makes `notices`, the text of
/// `THIRD-PARTY-NOTICES`, untrue of `closure`, the `(name, version)` of
/// every crate in the closure of the shipped binaries: a crate of the
/// closure with no index line, an index line for a crate or version not in
/// it, an index line given twice, and index lines out of order (crate name,
/// then version, each compared as text). Each problem names the crate and
/// version it is about.
pub(crate) fn notices_problems(closure: &[(&str, &str)], notices: &str) -> Vec<String> {
    let entries = index_entries(notices);
    let mut problems = Vec::new();
    let mut counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (name, version) in &entries {
        *counts.entry((name, version)).or_default() += 1;
    }
    for ((name, version), count) in &counts {
        if *count > 1 {
            problems.push(format!("{name} {version} has {count} index lines, not one"));
        }
    }
    for pair in entries.windows(2) {
        if pair[1] < pair[0] {
            problems.push(format!(
                "{} {} comes after {} {}: the index goes by crate name, then version",
                pair[1].0, pair[1].1, pair[0].0, pair[0].1
            ));
        }
    }
    let wanted: BTreeSet<(&str, &str)> = closure.iter().copied().collect();
    for (name, version) in &wanted {
        if !counts.contains_key(&(name, version)) {
            problems.push(format!(
                "{name} {version} is in the closure of the shipped binaries and has no index line"
            ));
        }
    }
    for (name, version) in counts.keys() {
        if !wanted.contains(&(name, version)) {
            problems.push(format!(
                "{name} {version} has an index line but is not in the closure of the shipped binaries"
            ));
        }
    }
    problems
}

// --- each text from the crate's own files ---------------------------------------------------

/// `text` as words: lower case, every run of characters that are not
/// letters or digits one space. License texts differ in wrapping, quotes
/// and punctuation, never in these words.
fn words(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut space = true;
    for c in text.chars() {
        if c.is_alphanumeric() {
            out.extend(c.to_lowercase());
            space = false;
        } else if !space {
            out.push(' ');
            space = true;
        }
    }
    out.trim_end().to_owned()
}

/// The licenses whose text `text` holds, by phrases each license's text has
/// and no other accepted license's has (as words, see [`words`]). An
/// exception (`LLVM-exception`) is named with its license:
/// `Apache-2.0 WITH LLVM-exception`.
fn texts_in(text: &str) -> BTreeSet<&'static str> {
    let w = words(text);
    let has = |phrase: &str| w.contains(phrase);
    let mut found = BTreeSet::new();
    let mit_grant =
        has("permission is hereby granted free of charge to any person obtaining a copy");
    // Some MIT texts add "(including the next paragraph)" between the two.
    if mit_grant
        && has("the above copyright notice and this permission notice")
        && has("shall be included in all copies or substantial portions of the software")
    {
        found.insert("MIT");
    }
    if mit_grant && !has("subject to the following conditions") {
        found.insert("MIT-0");
    }
    if has(
        "permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted",
    ) || has(
        "permission to use copy modify and distribute this software for any purpose with or without fee is hereby granted",
    ) {
        found.insert("ISC");
    }
    let apache = has("apache license")
        && has("version 2 0")
        && has("terms and conditions for use reproduction and distribution");
    if apache {
        found.insert("Apache-2.0");
        if has("llvm exceptions to the apache 2 0 license") {
            found.insert("Apache-2.0 WITH LLVM-exception");
        }
    }
    if has(
        "redistribution and use in source and binary forms with or without modification are permitted provided that the following conditions are met",
    ) {
        if has("may be used to endorse or promote products derived from this software") {
            found.insert("BSD-3-Clause");
        } else {
            found.insert("BSD-2-Clause");
        }
    }
    if has("this software is provided as is without any express or implied warranty")
        && has("altered source versions must be plainly marked as such")
    {
        found.insert("Zlib");
    }
    if has("unicode license v3") {
        found.insert("Unicode-3.0");
    }
    if has("unicode inc license agreement data files and software") {
        found.insert("Unicode-DFS-2016");
    }
    if has("community data license agreement permissive version 2 0") {
        found.insert("CDLA-Permissive-2.0");
    }
    if has("blue oak model license") && has("version 1 0 0") {
        found.insert("BlueOak-1.0.0");
    }
    if has("python software foundation license") || has("psf license agreement") {
        found.insert("Python-2.0.1");
    }
    if has("mozilla public license version 2 0") {
        found.insert("MPL-2.0");
    }
    if has("boost software license version 1 0") {
        found.insert("BSL-1.0");
    }
    if has("this is free and unencumbered software released into the public domain") {
        found.insert("Unlicense");
    }
    found
}

/// Whether `name`, a file name, is a license file's: `LICENSE`, `LICENCE`
/// or `COPYING`, with any suffix (`LICENSE-MIT`, `LICENSE.txt`), in any case.
fn license_file_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["license", "licence", "copying"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// The crate's own license files in `crate_dir`: each license file at its
/// root, and every file of a `license`, `licenses`, `licence` or `licences`
/// directory there. Sorted, so a crate's problems come in one order.
fn own_license_files(crate_dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(crate_dir) else {
        return files;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_file() && license_file_name(&name) {
            files.push(path);
        } else if path.is_dir()
            && ["license", "licenses", "licence", "licences"]
                .contains(&name.to_ascii_lowercase().as_str())
            && let Ok(inner) = fs::read_dir(&path)
        {
            files.extend(inner.flatten().map(|e| e.path()).filter(|p| p.is_file()));
        }
    }
    files.sort();
    files
}

/// The license files below the root of `crate_dir`, at any depth, that
/// [`own_license_files`] does not list: a package that keeps a license's
/// text in a subdirectory (`stdlib/LICENSE`, `vendor/typeshed/LICENSE`)
/// ships it there. Hidden directories and `target` are skipped. Sorted.
fn deep_license_files(crate_dir: &Path) -> Vec<PathBuf> {
    let top: BTreeSet<PathBuf> = own_license_files(crate_dir).into_iter().collect();
    let mut found = Vec::new();
    let mut dirs = vec![crate_dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() && !name.starts_with('.') && name != "target" {
                dirs.push(path);
            } else if kind.is_file()
                && dir != crate_dir
                && license_file_name(&name)
                && !top.contains(&path)
            {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The SHA-256 of the file at `path`, in lowercase hex, as `about.toml`
/// writes a clarification's `checksum`. Python's hashlib computes it, as it
/// lists archives for `package --check`.
pub(crate) fn sha256_hex(path: &Path) -> Option<String> {
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import hashlib, sys\n\
             print(hashlib.sha256(open(sys.argv[1], 'rb').read()).hexdigest())",
        ])
        .arg(path)
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// One file of a clarification: `[[<crate>.clarify.files]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClarifiedFile {
    pub path: String,
    /// The license whose text the file holds; the clarification's own when
    /// the entry names none.
    pub license: Option<String>,
    pub checksum: String,
}

/// `[<crate>.clarify]`: the crate's license, and the files that hold its
/// texts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Clarification {
    pub license: Option<String>,
    pub files: Vec<ClarifiedFile>,
}

/// What #451's checks read of `about.toml`, cargo-about's config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct About {
    /// `accepted`: the licenses accepted, in the order that decides every
    /// choice.
    pub accepted: Vec<String>,
    /// `[<crate>] accepted`: more licenses for that crate only (deny.toml's
    /// exceptions).
    pub crate_accepted: BTreeMap<String, Vec<String>>,
    /// `[<crate>.clarify]`.
    pub clarify: BTreeMap<String, Clarification>,
    /// `[[upstream]]`: the texts of crates whose package holds none.
    pub upstream: Vec<Upstream>,
    /// `[[apache-without-text]]`: the crates, by name and version, taken
    /// under [`UNWRITTEN_LICENSE`] with no text of their own (8098896493
    /// on #451).
    pub apache_without_text: BTreeSet<(String, String)>,
}

/// The table that names a crate taken under [`UNWRITTEN_LICENSE`] with no
/// text of its own. Like `[[upstream]]`, it is xtask's, below the part of
/// about.toml cargo-about is given: cargo-about refuses a clarification
/// that names no file.
const APACHE_WITHOUT_TEXT: &str = "apache-without-text";

/// One `[[upstream]]` entry of `about.toml` (#451, 8091232157): the text
/// of a crate whose package holds no license file, from its repository at
/// the commit it was published from, for that crate at that version only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Upstream {
    pub krate: String,
    pub version: String,
    /// `https://github.com/<owner>/<name>`.
    pub repository: String,
    /// The commit, 40 hex digits.
    pub commit: String,
    /// Where the commit comes from: [`FROM_VCS_INFO`], or `tag <tag>` for
    /// a crate published without a `.cargo_vcs_info.json`.
    pub from: String,
    /// The file's path in the repository.
    pub path: String,
    /// The license whose text the file is.
    pub license: String,
    pub sha256: String,
}

/// Where the upstream texts are kept, below the repository root:
/// `<owner>/<name>/<commit>/<path>` below it.
pub(crate) const UPSTREAM_DIR: &str = "packaging/notices/upstream";

/// An upstream entry's `from` when its commit is the crate's own
/// `.cargo_vcs_info.json`'s.
pub(crate) const FROM_VCS_INFO: &str = ".cargo_vcs_info.json";

/// The `(owner, name)` of a GitHub repository URL, as written:
/// `https://github.com/<owner>/<name>`, with or without `.git`, a trailing
/// `/` or a path below it (`/tree/main/<dir>`).
fn github_repository(url: &str) -> Option<(String, String)> {
    let rest = url
        .trim()
        .trim_start_matches("git+")
        .strip_prefix("https://github.com/")
        .or_else(|| url.trim().strip_prefix("http://github.com/"))?;
    let mut parts = rest.split('/').filter(|part| !part.is_empty());
    let owner = parts.next()?;
    let name = parts.next()?;
    let name = name.strip_suffix(".git").unwrap_or(name);
    let plain = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    (plain(owner) && plain(name)).then(|| (owner.to_owned(), name.to_owned()))
}

impl Upstream {
    /// Where the generator keeps the entry's file, below the repository
    /// root: `UPSTREAM_DIR/<owner>/<name>/<commit>/<path>`. `None` for an
    /// entry whose repository, commit or path does not make a plain path.
    fn kept_at(&self) -> Option<PathBuf> {
        let (owner, name) = github_repository(&self.repository)?;
        let commit_ok = self.commit.len() == 40
            && self
                .commit
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let path_ok = !self.path.is_empty()
            && self.path.split('/').all(|part| {
                !part.is_empty() && part != "." && part != ".." && !part.contains('\\')
            });
        (commit_ok && path_ok).then(|| {
            Path::new(UPSTREAM_DIR)
                .join(owner)
                .join(name)
                .join(&self.commit)
                .join(&self.path)
        })
    }
}

/// Reads one `[[upstream]]` table: every key, none more.
fn read_upstream(table: &DeTable<'_>) -> Result<Upstream, String> {
    const KEYS: [&str; 8] = [
        "crate",
        "version",
        "repository",
        "commit",
        "from",
        "path",
        "license",
        "sha256",
    ];
    for (key, _) in table {
        if !KEYS.contains(&key.get_ref().as_ref()) {
            return Err(format!(
                "about.toml: an [[upstream]] entry has the key `{}`, which is not one of {}",
                key.get_ref(),
                KEYS.join(", ")
            ));
        }
    }
    let get = |key: &str| {
        string(table, key).ok_or_else(|| {
            format!(
                "about.toml: an [[upstream]] entry ({}) has no `{key}`",
                string(table, "crate").unwrap_or_else(|| "with no crate".to_owned())
            )
        })
    };
    Ok(Upstream {
        krate: get("crate")?,
        version: get("version")?,
        repository: get("repository")?,
        commit: get("commit")?,
        from: get("from")?,
        path: get("path")?,
        license: get("license")?,
        sha256: get("sha256")?.to_ascii_lowercase(),
    })
}

/// The part of `text`, an `about.toml`, that cargo-about reads: all of it
/// up to its first `[[upstream]]` or `[[apache-without-text]]` line.
/// cargo-about takes every table it does not know for a crate's, and
/// refuses keys it does not know, so xtask's own entries come last and are
/// cut off. Refused when the cut changes what the rest says, or leaves one
/// of xtask's entries in it.
pub(crate) fn cargo_about_part(text: &str) -> Result<&str, String> {
    let ours = [
        "[[upstream]]".to_owned(),
        format!("[[{APACHE_WITHOUT_TEXT}]]"),
    ];
    let mut at = 0;
    let mut cut = text.len();
    for line in text.split_inclusive('\n') {
        if ours.iter().any(|table| line.trim_end() == table) {
            cut = at;
            break;
        }
        at += line.len();
    }
    let head = &text[..cut];
    let whole = read_about(text)?;
    let part = read_about(head)?;
    if !part.upstream.is_empty()
        || !part.apache_without_text.is_empty()
        || part.accepted != whole.accepted
        || part.crate_accepted != whole.crate_accepted
        || part.clarify != whole.clarify
    {
        return Err(format!(
            "about.toml: keep every table above the first `[[upstream]]` or \
             `[[{APACHE_WITHOUT_TEXT}]]` line, and those entries below it"
        ));
    }
    Ok(head)
}

/// Reads one `[[apache-without-text]]` table: `crate` and `version`, no
/// more.
fn read_apache_without_text(table: &DeTable<'_>) -> Result<(String, String), String> {
    const KEYS: [&str; 2] = ["crate", "version"];
    for (key, _) in table {
        if !KEYS.contains(&key.get_ref().as_ref()) {
            return Err(format!(
                "about.toml: an [[{APACHE_WITHOUT_TEXT}]] entry has the key `{}`, which is not \
                 one of {}",
                key.get_ref(),
                KEYS.join(", ")
            ));
        }
    }
    match (string(table, "crate"), string(table, "version")) {
        (Some(krate), Some(version)) => Ok((krate, version)),
        _ => Err(format!(
            "about.toml: an [[{APACHE_WITHOUT_TEXT}]] entry needs a `crate` and a `version`"
        )),
    }
}

fn strings(value: &DeValue<'_>) -> Option<Vec<String>> {
    match value {
        DeValue::Array(items) => items
            .iter()
            .map(|item| match item.get_ref() {
                DeValue::String(text) => Some(text.to_string()),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

fn string(table: &DeTable<'_>, key: &str) -> Option<String> {
    match table.get(key).map(|v| v.get_ref()) {
        Some(DeValue::String(text)) => Some(text.to_string()),
        _ => None,
    }
}

/// Reads `text`, an `about.toml`: the keys #451's checks use. Keys
/// cargo-about reads and these checks do not (`targets`, the `ignore-*`
/// switches) are left to it.
pub(crate) fn read_about(text: &str) -> Result<About, String> {
    let table = DeTable::parse(text).map_err(|e| format!("about.toml is not TOML: {e}"))?;
    let table = table.get_ref();
    let accepted = table
        .get("accepted")
        .and_then(|v| strings(v.get_ref()))
        .ok_or("about.toml has no `accepted` list of licenses")?;
    let mut about = About {
        accepted,
        ..About::default()
    };
    if let Some(entries) = table.get("upstream") {
        let DeValue::Array(entries) = entries.get_ref() else {
            return Err("about.toml's `upstream` is not a list of [[upstream]] tables".to_owned());
        };
        for entry in entries {
            let DeValue::Table(entry) = entry.get_ref() else {
                return Err("about.toml's `upstream` holds a non-table".to_owned());
            };
            about.upstream.push(read_upstream(entry)?);
        }
    }
    if let Some(entries) = table.get(APACHE_WITHOUT_TEXT) {
        let DeValue::Array(entries) = entries.get_ref() else {
            return Err(format!(
                "about.toml's `{APACHE_WITHOUT_TEXT}` is not a list of [[{APACHE_WITHOUT_TEXT}]] \
                 tables"
            ));
        };
        for entry in entries {
            let DeValue::Table(entry) = entry.get_ref() else {
                return Err(format!(
                    "about.toml's `{APACHE_WITHOUT_TEXT}` holds a non-table"
                ));
            };
            about
                .apache_without_text
                .insert(read_apache_without_text(entry)?);
        }
    }
    for (key, value) in table {
        let DeValue::Table(krate) = value.get_ref() else {
            continue;
        };
        let name = key.get_ref().to_string();
        if let Some(extra) = krate.get("accepted") {
            let extra = strings(extra.get_ref()).ok_or_else(|| {
                format!("about.toml's [{name}] accepted is not a list of licenses")
            })?;
            about.crate_accepted.insert(name.clone(), extra);
        }
        let Some(clarify) = krate.get("clarify") else {
            continue;
        };
        let DeValue::Table(clarify) = clarify.get_ref() else {
            return Err(format!("about.toml's {name}.clarify is not a table"));
        };
        let mut clarification = Clarification {
            license: string(clarify, "license"),
            files: Vec::new(),
        };
        if let Some(files) = clarify.get("files") {
            let DeValue::Array(files) = files.get_ref() else {
                return Err(format!("about.toml's {name}.clarify.files is not a list"));
            };
            for file in files {
                let DeValue::Table(file) = file.get_ref() else {
                    return Err(format!(
                        "about.toml's {name}.clarify.files holds a non-table"
                    ));
                };
                let (Some(path), Some(checksum)) = (string(file, "path"), string(file, "checksum"))
                else {
                    return Err(format!(
                        "a file of about.toml's {name}.clarify has no path or no checksum"
                    ));
                };
                clarification.files.push(ClarifiedFile {
                    path,
                    license: string(file, "license"),
                    checksum: checksum.to_ascii_lowercase(),
                });
            }
        }
        about.clarify.insert(name, clarification);
    }
    Ok(about)
}

/// A crate's `[package]` name, version, `license` and `repository`, from
/// the `Cargo.toml` of its packaged source.
struct Package {
    name: String,
    version: String,
    license: Option<String>,
    repository: Option<String>,
}

fn package_of(crate_dir: &Path) -> Result<Package, String> {
    let path = crate_dir.join("Cargo.toml");
    let text =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let manifest =
        DeTable::parse(&text).map_err(|e| format!("{} is not TOML: {e}", path.display()))?;
    let Some(DeValue::Table(package)) = manifest.get_ref().get("package").map(|v| v.get_ref())
    else {
        return Err(format!("{} has no [package]", path.display()));
    };
    let (Some(name), Some(version)) = (string(package, "name"), string(package, "version")) else {
        return Err(format!("{} has no package name or version", path.display()));
    };
    Ok(Package {
        name,
        version,
        license: string(package, "license"),
        repository: string(package, "repository"),
    })
}

/// The licenses a crate is taken under, as [`taken_under`] gives them, one
/// by one.
pub(crate) fn licenses_of(taken: &str) -> Vec<&str> {
    taken.split(" AND ").collect()
}

/// Where one text of a crate comes from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    /// A file of the crate's package, at this path in it; `clarified` when
    /// `about.toml` names it.
    Own { path: String, clarified: bool },
    /// The file at `path` in `repository` at `commit` (an `[[upstream]]`
    /// entry), for a crate whose package holds no license file.
    Upstream {
        repository: String,
        commit: String,
        path: String,
    },
    /// The same, for a crate whose package holds license files: files with
    /// no text only (`texts: false`), or files with texts, which the
    /// notices list beside this one (the reviewer's read of 2be87cad,
    /// finding 3, and the architect's ruling 8107511683 on #547).
    UpstreamBeside {
        repository: String,
        commit: String,
        path: String,
        texts: bool,
    },
    /// No text of its own: a crate about.toml takes under
    /// [`UNWRITTEN_LICENSE`] by name and version, which `offered` that license among
    /// others (its `Cargo.toml`'s `license`). Its text is empty; the file
    /// points it to an Apache-2.0 text another crate ships.
    Unwritten { offered: String },
}

/// One text a crate ships under: the license, where the text comes from,
/// and the text, whole.
#[derive(Debug, Clone)]
struct Text {
    license: String,
    origin: Origin,
    text: String,
}

/// What `THIRD-PARTY-NOTICES` says of one crate.
#[derive(Debug, Clone)]
struct CrateTexts {
    name: String,
    version: String,
    /// The licenses it is taken under, `AND`-joined.
    taken: String,
    texts: Vec<Text>,
}

/// The file's text, whole, as UTF-8.
fn read_text(path: &Path, shown: &str, id: &str) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("{id}: cannot read {shown}: {e}"))?;
    String::from_utf8(bytes).map_err(|_| format!("{id}: {shown} is not UTF-8 text"))
}

/// The fewest bytes a license file may hold and still hold a license's
/// text: the shortest texts the closure takes (MIT-0, ISC, Zlib) are three
/// times as long.
const LEAST_TEXT_BYTES: usize = 256;

/// Why a license file of a package, `bytes`, holds no license text, or
/// `None` (8091877346 on #451): its whole content is a relative path, a
/// link written out as text (sqlx-core 0.9.0's `LICENSE-APACHE` is
/// `../../LICENSE-APACHE`), or it is shorter than [`LEAST_TEXT_BYTES`].
fn no_license_text(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let whole = text.trim();
    let path_like = !whole.is_empty()
        && !whole.starts_with('/')
        && !whole.contains("://")
        && whole
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+/".contains(c));
    if path_like {
        let shown: String = whole.chars().take(60).collect();
        let more = if whole.chars().count() > 60 {
            "..."
        } else {
            ""
        };
        Some(format!(
            "its whole content is the relative path `{shown}{more}`, a link written out as text"
        ))
    } else if bytes.len() < LEAST_TEXT_BYTES {
        Some(format!(
            "it is {} bytes, under {LEAST_TEXT_BYTES}",
            bytes.len()
        ))
    } else {
        None
    }
}

/// Whether `texts` already hold a text of `license` from a top-level file
/// of the package (one with no `/` in its path).
fn top_held(texts: &[Text], license: &str) -> bool {
    texts.iter().any(|t| {
        t.license == license
            && matches!(&t.origin, Origin::Own { path, clarified: false } if !path.contains('/'))
    })
}

/// The one license a crate may be taken under with no text of its own, and
/// only when about.toml names it in an `[[apache-without-text]]` entry
/// (8098896493 on #451). Its text is the same file for every
/// project and holds no copyright line, so THIRD-PARTY-NOTICES points such
/// a crate to the Apache-2.0 text it prints for the other crates. dunce
/// 1.0.5 is the one case: it offers `CC0-1.0 OR MIT-0 OR Apache-2.0` and
/// packages the text of CC0-1.0 alone, a license we do not take.
const UNWRITTEN_LICENSE: &str = "Apache-2.0";

/// Why the crate in `crate_dir`, which about.toml takes under
/// [`UNWRITTEN_LICENSE`] with no text of its own, cannot be: it does not
/// offer that license, its package holds a `NOTICE` file (Apache-2.0, 4 (d),
/// asks for it to go with the work, so its text is the crate's own after
/// all) or a `COPYRIGHT` file (its copyright lines would be lost without a
/// word: 8107511683 on #547), or a file of its package holds the license's
/// text (then the clarification names that file). Each problem names the
/// crate.
fn unwritten_problems(
    crate_dir: &Path,
    id: &str,
    expression: &str,
    package: &Package,
) -> Vec<String> {
    let mut problems = Vec::new();
    let offered = package.license.as_deref().unwrap_or("");
    let offers = parse(offered).is_ok_and(|parsed| {
        take(&parsed, &[UNWRITTEN_LICENSE]).is_ok_and(|(taken, _)| taken == [UNWRITTEN_LICENSE])
    });
    if !offers {
        problems.push(format!(
            "{id}: about.toml takes it under {expression} with no text of its own, and its \
             Cargo.toml offers `{offered}`"
        ));
    }
    if let Ok(entries) = fs::read_dir(crate_dir) {
        let mut notices: Vec<String> = entries
            .flatten()
            .filter(|e| e.path().is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|f| {
                let lower = f.to_ascii_lowercase();
                lower.starts_with("notice") || lower.starts_with("copyright")
            })
            .collect();
        notices.sort();
        for notice in notices {
            problems.push(format!(
                "{id}: about.toml takes it under {expression} with no text of its own, and its \
                 package holds {notice}: clarify its license files instead"
            ));
        }
    }
    let top = own_license_files(crate_dir);
    let deep = deep_license_files(crate_dir);
    for file in top.iter().chain(deep.iter()) {
        let Ok(bytes) = fs::read(file) else { continue };
        if no_license_text(&bytes).is_none()
            && texts_in(&String::from_utf8_lossy(&bytes)).contains(UNWRITTEN_LICENSE)
        {
            let shown = file.strip_prefix(crate_dir).unwrap_or(file).display();
            problems.push(format!(
                "{id}: about.toml takes it under {expression} with no text of its own, and its \
                 {shown} holds that text: name the file in its clarification"
            ));
        }
    }
    problems
}

/// Whether `text` is a `NOTICE` file's, which goes with a crate's
/// Apache-2.0 text and is not one.
fn notice(text: &Text) -> bool {
    let path = match &text.origin {
        Origin::Own { path, .. }
        | Origin::Upstream { path, .. }
        | Origin::UpstreamBeside { path, .. } => path,
        Origin::Unwritten { .. } => return false,
    };
    Path::new(path).file_name().is_some_and(|f| {
        f.to_string_lossy()
            .to_ascii_lowercase()
            .starts_with("notice")
    })
}

/// The commit of the crate's `.cargo_vcs_info.json`, if it has one.
fn vcs_commit(crate_dir: &Path) -> Option<Result<String, String>> {
    let text = fs::read_to_string(crate_dir.join(FROM_VCS_INFO)).ok()?;
    Some(
        serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|info| info["git"]["sha1"].as_str().map(str::to_owned))
            .ok_or_else(|| format!("its {FROM_VCS_INFO} names no git commit")),
    )
}

/// #451, criterion 3, for the crate whose packaged source is `crate_dir`:
/// the license it is taken under and each text of it, or why it cannot be
/// in `THIRD-PARTY-NOTICES` under `about`. The license is the
/// clarification's, if `about` has one, else the crate's `Cargo.toml`'s,
/// as [`taken_under`] reads it with `about`'s `accepted` order and the
/// crate's own extra licenses. Each text comes from exactly one place:
/// - a clarified crate: the files its clarification names, each with its
///   sha256;
/// - a crate with `[[upstream]]` entries for its name: those entries,
///   which must be for its version, its repository and the commit of its
///   `.cargo_vcs_info.json`, each file kept below `root` with its sha256;
/// - a crate named as taken under [`UNWRITTEN_LICENSE`] with no text of its
///   own (an `[[apache-without-text]]` entry for its name and version):
///   none, and [`unwritten_problems`] says why it cannot be so taken;
/// - any other crate: its own license files ([`own_license_files`]) that
///   hold that license's text ([`texts_in`]).
///
/// A file that holds no license text ([`no_license_text`]) never counts as
/// one, and a clarification may not name it. A crate taken under
/// Apache-2.0 also ships the `NOTICE` files at its package's root, which
/// do not count as its text either. No text is ever filled in from
/// elsewhere. Each problem names the crate and version.
fn crate_texts(root: &Path, crate_dir: &Path, about: &About) -> Result<CrateTexts, Vec<String>> {
    let package =
        package_of(crate_dir).map_err(|e| vec![format!("{}: {e}", crate_dir.display())])?;
    let (name, version) = (package.name.clone(), package.version.clone());
    let id = format!("{name} {version}");
    let clarification = about.clarify.get(&name);
    let named: Vec<&Upstream> = about.upstream.iter().filter(|u| u.krate == name).collect();
    let upstream: Vec<&Upstream> = named
        .iter()
        .copied()
        .filter(|u| u.version == version)
        .collect();
    if !named.is_empty() && upstream.is_empty() {
        let versions: BTreeSet<&str> = named.iter().map(|u| u.version.as_str()).collect();
        return Err(vec![format!(
            "{id}: about.toml's upstream texts are for {name} {}: renew them for {version} \
             (the commit, and the text and its sha256 at that commit)",
            versions.into_iter().collect::<Vec<_>>().join(", ")
        )]);
    }
    if clarification.is_some() && !upstream.is_empty() {
        return Err(vec![format!(
            "{id}: about.toml both clarifies it and gives it upstream texts; keep one"
        )]);
    }
    let Some(expression) = clarification
        .and_then(|c| c.license.clone())
        .or(package.license.clone())
    else {
        return Err(vec![format!(
            "{id}: its Cargo.toml has no `license` and about.toml clarifies none"
        )]);
    };
    let mut accepted: Vec<&str> = about.accepted.iter().map(String::as_str).collect();
    if let Some(extra) = about.crate_accepted.get(&name) {
        accepted.extend(extra.iter().map(String::as_str));
    }
    let taken = taken_under(&expression, &accepted).map_err(|e| vec![format!("{id}: {e}")])?;
    let wanted = licenses_of(&taken);
    let mut problems = Vec::new();
    let mut texts: Vec<Text> = Vec::new();
    // The license files of the package that hold no license text, with
    // why: none of them ever counts as a text (8098896493 on #451).
    let mut no_text: Vec<(String, String)> = Vec::new();
    // A crate named in about.toml as taken under Apache-2.0 with no text of
    // its own: an [[apache-without-text]] entry for its name and version.
    let unwritten = about
        .apache_without_text
        .contains(&(name.clone(), version.clone()));
    if unwritten && (clarification.is_some() || !upstream.is_empty()) {
        problems.push(format!(
            "{id}: about.toml names it as taken under {UNWRITTEN_LICENSE} with no text of its \
             own, and gives it texts too; keep one"
        ));
    } else if unwritten {
        problems.extend(unwritten_problems(crate_dir, &id, &expression, &package));
        texts.push(Text {
            license: UNWRITTEN_LICENSE.to_owned(),
            origin: Origin::Unwritten {
                offered: package.license.clone().unwrap_or_default(),
            },
            text: String::new(),
        });
    } else if let Some(clarification) = clarification {
        for file in &clarification.files {
            let path = crate_dir.join(&file.path);
            match sha256_hex(&path) {
                None => problems.push(format!(
                    "{id}: about.toml's clarification names {}, which the crate does not hold",
                    file.path
                )),
                Some(sum) if sum != file.checksum => problems.push(format!(
                    "{id}: about.toml's clarification gives {} the sha256 {}, and the crate's has {sum}",
                    file.path, file.checksum
                )),
                Some(_) => {
                    let of = file.license.clone().unwrap_or_else(|| expression.clone());
                    let text = match read_text(&path, &file.path, &id) {
                        Ok(text) => text,
                        Err(problem) => {
                            problems.push(problem);
                            continue;
                        }
                    };
                    // Pinned, it would print a path or a line as a license.
                    if let Some(why) = no_license_text(text.as_bytes()) {
                        problems.push(format!(
                            "{id}: about.toml's clarification names {}, which holds no license \
                             text ({why})",
                            file.path
                        ));
                        continue;
                    }
                    for license in licenses_of(&of) {
                        if wanted.contains(&license) {
                            texts.push(Text {
                                license: license.to_owned(),
                                origin: Origin::Own {
                                    path: file.path.clone(),
                                    clarified: true,
                                },
                                text: text.clone(),
                            });
                        }
                    }
                }
            }
        }
    } else if !upstream.is_empty() {
        let own_repository = package.repository.as_deref().and_then(github_repository);
        let commit = vcs_commit(crate_dir);
        for entry in &upstream {
            let at = format!("its upstream text {}", entry.path);
            let Some(kept) = entry.kept_at() else {
                problems.push(format!(
                    "{id}: about.toml's upstream entry is not a GitHub repository, a 40-digit \
                     commit and a plain path: {} {} {}",
                    entry.repository, entry.commit, entry.path
                ));
                continue;
            };
            let lower = |pair: &(String, String)| (pair.0.to_lowercase(), pair.1.to_lowercase());
            if github_repository(&entry.repository).map(|r| lower(&r))
                != own_repository.as_ref().map(lower)
            {
                problems.push(format!(
                    "{id}: about.toml takes {at} from {}, and the crate's repository is {}",
                    entry.repository,
                    package.repository.as_deref().unwrap_or("not given")
                ));
            }
            match (&commit, entry.from.as_str()) {
                (Some(Ok(own)), FROM_VCS_INFO) if *own == entry.commit => {}
                (Some(Ok(own)), FROM_VCS_INFO) => problems.push(format!(
                    "{id}: about.toml takes {at} at {}, and its {FROM_VCS_INFO} says {own}",
                    entry.commit
                )),
                (Some(Err(error)), _) => problems.push(format!("{id}: {error}")),
                (None, FROM_VCS_INFO) => problems.push(format!(
                    "{id}: about.toml takes {at} from its {FROM_VCS_INFO}, which it does not have"
                )),
                (Some(Ok(_)), from) if from.starts_with("tag ") => problems.push(format!(
                    "{id}: it has a {FROM_VCS_INFO}: take {at} at its commit, not at a tag"
                )),
                (None, from) if from.starts_with("tag ") && from.len() > 4 => {}
                (_, from) => problems.push(format!(
                    "{id}: about.toml's `from` for {at} is `{from}`: say `{FROM_VCS_INFO}` or `tag <tag>`"
                )),
            }
            if !wanted.contains(&entry.license.as_str()) {
                problems.push(format!(
                    "{id}: about.toml gives {at} as {}, and the crate is taken under {taken}",
                    entry.license
                ));
                continue;
            }
            let shown = kept.display().to_string();
            match sha256_hex(&root.join(&kept)) {
                None => problems.push(format!("{id}: {shown} is not in the repository")),
                Some(sum) if sum != entry.sha256 => problems.push(format!(
                    "{id}: about.toml gives {shown} the sha256 {}, and the file has {sum}",
                    entry.sha256
                )),
                Some(_) => match read_text(&root.join(&kept), &shown, &id) {
                    Ok(text) => {
                        let notice = Path::new(&entry.path).file_name().is_some_and(|f| {
                            f.to_string_lossy()
                                .to_ascii_lowercase()
                                .starts_with("notice")
                        });
                        if !notice && !texts_in(&text).contains(entry.license.as_str()) {
                            problems
                                .push(format!("{id}: {shown} holds no text of {}", entry.license));
                        }
                        texts.push(Text {
                            license: entry.license.clone(),
                            origin: Origin::Upstream {
                                repository: entry.repository.clone(),
                                commit: entry.commit.clone(),
                                path: entry.path.clone(),
                            },
                            text,
                        });
                    }
                    Err(problem) => problems.push(problem),
                },
            }
        }
        // What the package holds is read too: each license file with a
        // text is listed under every license it holds, and the upstream
        // texts say whether the package holds license files at all
        // (8107511683 on #547, finding 3).
        let mut holds_file = false;
        let mut holds_text = false;
        let mut own: Vec<Text> = Vec::new();
        for file in own_license_files(crate_dir)
            .iter()
            .chain(deep_license_files(crate_dir).iter())
        {
            holds_file = true;
            let shown = file
                .strip_prefix(crate_dir)
                .unwrap_or(file)
                .display()
                .to_string();
            let Ok(bytes) = fs::read(file) else { continue };
            if no_license_text(&bytes).is_some() {
                continue;
            }
            holds_text = true;
            let text = match read_text(file, &shown, &id) {
                Ok(text) => text,
                Err(problem) => {
                    problems.push(problem);
                    continue;
                }
            };
            if texts.iter().any(|t| t.text == text) {
                problems.push(format!(
                    "{id}: its package holds {shown}, the text about.toml takes from its \
                     repository: take it from the package, and remove the upstream entry"
                ));
                continue;
            }
            let found = texts_in(&text);
            if found.is_empty() {
                problems.push(format!(
                    "{id}: its package holds {shown}, a text of no license the generator \
                     knows: name its license in a clarification in about.toml"
                ));
                continue;
            }
            own.extend(found.into_iter().map(|license| Text {
                license: license.to_owned(),
                origin: Origin::Own {
                    path: shown.clone(),
                    clarified: false,
                },
                text: text.clone(),
            }));
        }
        if holds_file {
            for text in &mut texts {
                if let Origin::Upstream {
                    repository,
                    commit,
                    path,
                } = &text.origin
                {
                    text.origin = Origin::UpstreamBeside {
                        repository: repository.clone(),
                        commit: commit.clone(),
                        path: path.clone(),
                        texts: holds_text,
                    };
                }
            }
        }
        texts.extend(own);
    } else {
        // The package's top-level license files first; a license none of
        // them holds is looked for deeper, as cargo-about does.
        let top = own_license_files(crate_dir);
        let deep = deep_license_files(crate_dir);
        for (file, top_level) in top
            .iter()
            .map(|f| (f, true))
            .chain(deep.iter().map(|f| (f, false)))
        {
            let shown = file
                .strip_prefix(crate_dir)
                .unwrap_or(file)
                .display()
                .to_string();
            let Ok(bytes) = fs::read(file) else { continue };
            if let Some(why) = no_license_text(&bytes) {
                no_text.push((shown, why));
                continue;
            }
            let found = texts_in(&String::from_utf8_lossy(&bytes));
            let held: Vec<&str> = wanted
                .iter()
                .copied()
                .filter(|l| found.contains(l))
                .filter(|l| top_level || !top_held(&texts, l))
                .collect();
            if held.is_empty() {
                continue;
            }
            match read_text(file, &shown, &id) {
                Ok(text) => texts.extend(held.into_iter().map(|license| Text {
                    license: license.to_owned(),
                    origin: Origin::Own {
                        path: shown.clone(),
                        clarified: false,
                    },
                    text: text.clone(),
                })),
                Err(problem) => problems.push(problem),
            }
        }
    }
    // Apache-2.0, section 4 (d): a NOTICE file goes with the work.
    if let Some(apache) = wanted.iter().find(|l| l.starts_with("Apache-2.0"))
        && let Ok(entries) = fs::read_dir(crate_dir)
    {
        let mut notices: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name().is_some_and(|f| {
                        f.to_string_lossy()
                            .to_ascii_lowercase()
                            .starts_with("notice")
                    })
            })
            .collect();
        notices.sort();
        for file in notices {
            let shown = file
                .strip_prefix(crate_dir)
                .unwrap_or(&file)
                .display()
                .to_string();
            match read_text(&file, &shown, &id) {
                Ok(text) => texts.push(Text {
                    license: (*apache).to_owned(),
                    origin: Origin::Own {
                        path: shown,
                        clarified: false,
                    },
                    text,
                }),
                Err(problem) => problems.push(problem),
            }
        }
    }
    // A NOTICE goes with a text; it is not one.
    let texts_of = |license: &str| texts.iter().any(|t| t.license == license && !notice(t));
    for license in &wanted {
        if !texts_of(license) && !no_text.is_empty() {
            let files: Vec<String> = no_text
                .iter()
                .map(|(shown, why)| format!("{shown} holds no license text ({why})"))
                .collect();
            problems.push(format!(
                "{id}: taken under {taken}, and no text of {license} is in its own files: {}",
                files.join("; ")
            ));
        } else if !texts_of(license) {
            let files: Vec<String> = own_license_files(crate_dir)
                .iter()
                .filter_map(|f| f.strip_prefix(crate_dir).ok())
                .map(|f| f.display().to_string())
                .collect();
            problems.push(format!(
                "{id}: taken under {taken}, and no text of {license} is in its own files ({}), \
                 a clarification or an upstream entry in about.toml",
                if files.is_empty() {
                    "it has no license file".to_owned()
                } else {
                    format!("license files: {}", files.join(", "))
                }
            ));
        }
    }
    if problems.is_empty() {
        Ok(CrateTexts {
            name,
            version,
            taken,
            texts,
        })
    } else {
        Err(problems)
    }
}

/// #451, criterion 3: why the crate whose packaged source is `crate_dir`
/// cannot be in `THIRD-PARTY-NOTICES` under `about`, the text of the
/// generator's config (`about.toml`), as [`crate_texts`] finds it, with
/// upstream texts kept in this repository. Each problem names the crate
/// and version.
#[cfg(test)]
pub(crate) fn crate_license_problems(crate_dir: &Path, about: &str) -> Vec<String> {
    let parsed = match read_about(about) {
        Ok(parsed) => parsed,
        Err(error) => {
            let id = package_of(crate_dir)
                .map(|p| format!("{} {}", p.name, p.version))
                .unwrap_or_else(|_| crate_dir.display().to_string());
            return vec![format!("{id}: {error}")];
        }
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    crate_texts(&root, crate_dir, &parsed)
        .err()
        .unwrap_or_default()
}

// --- the generator ----------------------------------------------------------------------------

/// The cargo-about release the generator runs (ruling 8091232157):
/// `cargo install --locked cargo-about --version 0.9.3 --features cli`.
pub(crate) const CARGO_ABOUT_VERSION: &str = "0.9.3";

/// The packages whose binaries ship (ruling 3): `callgate-cli` builds
/// `callgate`, `callgate-worker` and `callgate-typecheck`, and
/// `callgate-schema` builds `callgate-schema-worker`.
const SHIPPED: [&str; 2] = [
    "crates/callgate-cli/Cargo.toml",
    "crates/callgate-schema/Cargo.toml",
];

/// The crate whose data the container image holds as a file, linked into no
/// binary, so cargo-about does not list it (#692); [`HEADER`] says where.
const IMAGE_ROOTS: &str = "webpki-root-certs";

/// Adds [`IMAGE_ROOTS`] to `listed` at its locked version, from the packaged
/// source `package roots` is built with.
fn add_image_roots(
    root: &Path,
    listed: &mut BTreeMap<(String, String), Listed>,
) -> Result<(), String> {
    let output = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let read: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("cargo metadata's output is not JSON: {e}"))?;
    let mut found = 0;
    for package in read["packages"].as_array().into_iter().flatten() {
        if package["name"] != IMAGE_ROOTS {
            continue;
        }
        let (Some(version), Some(manifest), Some(license)) = (
            package["version"].as_str(),
            package["manifest_path"].as_str(),
            package["license"].as_str(),
        ) else {
            return Err(format!("{IMAGE_ROOTS} has no version, path or license"));
        };
        found += 1;
        let dir = Path::new(manifest).parent().unwrap_or(root).to_path_buf();
        listed
            .entry((IMAGE_ROOTS.to_owned(), version.to_owned()))
            .or_insert(Listed {
                dir,
                ids: BTreeSet::from([license.to_owned()]),
                filled_in: false,
            });
    }
    if found == 1 {
        Ok(())
    } else {
        Err(format!(
            "Cargo.lock has {found} versions of {IMAGE_ROOTS}, not one"
        ))
    }
}

/// What cargo-about's JSON says of one third-party crate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed {
    /// Its packaged source.
    dir: PathBuf,
    /// The licenses cargo-about took it under.
    ids: BTreeSet<String>,
    /// Whether cargo-about filled in a text it found in none of the
    /// crate's files (`source_path: null`).
    filled_in: bool,
}

/// Reads cargo-about's JSON output: the third-party crates (those with a
/// `source`; workspace crates have none), keyed by name and version.
fn read_listing(json: &str) -> Result<BTreeMap<(String, String), Listed>, String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("cargo-about's output is not JSON: {e}"))?;
    let key = |package: &serde_json::Value| -> Option<(String, String)> {
        Some((
            package["name"].as_str()?.to_owned(),
            package["version"].as_str()?.to_owned(),
        ))
    };
    let mut listed = BTreeMap::new();
    for krate in value["crates"]
        .as_array()
        .ok_or("cargo-about's output has no crates")?
    {
        let package = &krate["package"];
        if package["source"].is_null() {
            continue;
        }
        let key = key(package).ok_or("a crate in cargo-about's output has no name or version")?;
        let manifest = package["manifest_path"]
            .as_str()
            .ok_or_else(|| format!("{} {} has no manifest_path", key.0, key.1))?;
        let dir = Path::new(manifest)
            .parent()
            .ok_or_else(|| format!("{} {}: {manifest} has no directory", key.0, key.1))?
            .to_path_buf();
        listed.insert(
            key,
            Listed {
                dir,
                ids: BTreeSet::new(),
                filled_in: false,
            },
        );
    }
    for license in value["licenses"]
        .as_array()
        .ok_or("cargo-about's output has no licenses")?
    {
        let id = license["id"]
            .as_str()
            .ok_or("a license in cargo-about's output has no id")?;
        for user in license["used_by"].as_array().into_iter().flatten() {
            let Some(key) = key(&user["crate"]) else {
                continue;
            };
            if let Some(entry) = listed.get_mut(&key) {
                entry.ids.insert(id.to_owned());
                entry.filled_in |= license["source_path"].is_null();
            }
        }
    }
    Ok(listed)
}

/// Runs cargo-about for each shipped package with `config`, offline, and
/// returns the union of the third-party crates it lists.
fn cargo_about(
    root: &Path,
    config: &Path,
    out: &Path,
) -> Result<BTreeMap<(String, String), Listed>, String> {
    let version = Command::new("cargo-about")
        .arg("--version")
        .output()
        .map_err(|e| {
            format!(
                "cannot run cargo-about ({e}): cargo install --locked cargo-about --version \
                 {CARGO_ABOUT_VERSION} --features cli"
            )
        })?;
    let found = String::from_utf8_lossy(&version.stdout).trim().to_owned();
    if found != format!("cargo-about {CARGO_ABOUT_VERSION}") {
        return Err(format!(
            "`cargo-about --version` says `{found}`; the notices are made with \
             {CARGO_ABOUT_VERSION}: cargo install --locked cargo-about --version {CARGO_ABOUT_VERSION} \
             --features cli"
        ));
    }
    let mut union: BTreeMap<(String, String), Listed> = BTreeMap::new();
    for manifest in SHIPPED {
        let json = out.join(format!(
            "{}.json",
            manifest
                .trim_end_matches("/Cargo.toml")
                .rsplit('/')
                .next()
                .unwrap_or("crate")
        ));
        let output = Command::new("cargo-about")
            .args(["generate", "--format", "json", "--frozen", "-c"])
            .arg(config)
            .arg("-m")
            .arg(root.join(manifest))
            .arg("-o")
            .arg(&json)
            .current_dir(root)
            .output()
            .map_err(|e| format!("cannot run cargo-about: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let tail: Vec<&str> = stderr.lines().rev().take(20).collect();
            return Err(format!(
                "cargo-about failed on {manifest} ({}); run `cargo fetch --locked` first if a \
                 source is missing:\n{}",
                output.status,
                tail.into_iter().rev().collect::<Vec<_>>().join("\n")
            ));
        }
        let text = fs::read_to_string(&json)
            .map_err(|e| format!("cannot read {}: {e}", json.display()))?;
        for (key, listed) in read_listing(&text)? {
            match union.get_mut(&key) {
                Some(seen) => {
                    seen.ids.extend(listed.ids);
                    seen.filled_in |= listed.filled_in;
                }
                None => {
                    union.insert(key, listed);
                }
            }
        }
    }
    Ok(union)
}

/// The header of `THIRD-PARTY-NOTICES`.
const HEADER: &str = "THIRD-PARTY-NOTICES

The third-party crates in the callgate binaries (callgate, callgate-worker,
callgate-schema-worker and callgate-typecheck) on every release target, the
license each one is taken under, and the text of that license. NOTICE and
licenses/, beside this file, are callgate's own.

The container image also holds the root certificates of webpki-root-certs, in
/etc/ssl/certs/ca-certificates.crt. It is listed below like the other crates.

This file is generated by `cargo xtask package notices` from Cargo.lock and
about.toml, with cargo-about 0.9.3. Each text is the crate's own: a license
file of its package, or, for a crate whose package holds none, the file of its
repository at the commit the crate was published from. Never edit this file by
hand: change about.toml or Cargo.lock, and run the command again.

Where a crate offers a choice of licenses, it is taken under the one named
below. A crate whose package holds only the text of a license it offers and we
do not take may be taken under Apache-2.0, named in about.toml: it points to an
Apache-2.0 text below, which is the same for every project.
";

/// The line that opens text block `k` of `n`, for the licenses `ids`.
fn block_line(k: usize, n: usize, ids: &str) -> String {
    format!("==== text {k} of {n} ({ids}) ====")
}

/// The line that ends a block's list of crates.
const BLOCK_RULE: &str = "====";

/// `crates` as `THIRD-PARTY-NOTICES`: the header, one index line per
/// crate in order (name, then version, compared as text), then each
/// distinct text once, below the list of the crates that ship it and where
/// each takes it from. Blocks go in the order of the first crate that
/// ships them.
fn render(crates: &[CrateTexts]) -> String {
    let mut sorted: Vec<&CrateTexts> = crates.iter().collect();
    sorted.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    let mut out = String::from(HEADER);
    out.push_str("\nCrates\n------\n\n");
    for krate in &sorted {
        let offered = krate.texts.iter().find_map(|t| match &t.origin {
            Origin::Unwritten { offered } => Some(offered),
            _ => None,
        });
        let license = match offered {
            Some(offered) => format!("{} (offered as {offered})", krate.taken),
            None => krate.taken.clone(),
        };
        out.push_str(&index_line(&krate.name, &krate.version, &license));
        out.push('\n');
    }
    // Each distinct text, with its users in index order.
    let mut blocks: Vec<(&str, Vec<(&CrateTexts, &Text)>)> = Vec::new();
    let mut unwritten: Vec<(&CrateTexts, &Text)> = Vec::new();
    for krate in &sorted {
        for text in &krate.texts {
            if matches!(text.origin, Origin::Unwritten { .. }) {
                unwritten.push((krate, text));
                continue;
            }
            match blocks.iter_mut().find(|(t, _)| *t == text.text) {
                Some((_, users)) => users.push((krate, text)),
                None => blocks.push((&text.text, vec![(krate, text)])),
            }
        }
    }
    // A crate taken under Apache-2.0 with no text of its own goes below the
    // Apache-2.0 text that the most crates ship ([`generate`] makes sure
    // there is one).
    if let Some((_, users)) = blocks
        .iter_mut()
        .enumerate()
        .filter(|(_, (text, users))| {
            users.iter().any(|(_, t)| t.license == UNWRITTEN_LICENSE)
                && texts_in(text).contains(UNWRITTEN_LICENSE)
        })
        .max_by_key(|(k, (_, users))| {
            let crates: BTreeSet<(&str, &str)> = users
                .iter()
                .map(|(c, _)| (c.name.as_str(), c.version.as_str()))
                .collect();
            (crates.len(), std::cmp::Reverse(*k))
        })
        .map(|(_, block)| block)
    {
        users.extend(unwritten);
        users.sort_by(|(a, _), (b, _)| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    }
    out.push_str("\nTexts\n-----\n");
    let n = blocks.len();
    for (k, (text, users)) in blocks.iter().enumerate() {
        let ids: BTreeSet<&str> = users.iter().map(|(_, t)| t.license.as_str()).collect();
        out.push('\n');
        out.push_str(&block_line(
            k + 1,
            n,
            &ids.into_iter().collect::<Vec<_>>().join(", "),
        ));
        out.push('\n');
        let mut lines: Vec<String> = users
            .iter()
            .map(|(krate, t)| {
                let from = match &t.origin {
                    Origin::Unwritten { offered } => format!(
                        "its package holds no {UNWRITTEN_LICENSE} text; it offers {offered} and is \
                         taken under {UNWRITTEN_LICENSE}, named in about.toml"
                    ),
                    Origin::Own {
                        path,
                        clarified: false,
                    } => format!("{path} in its package"),
                    Origin::Own {
                        path,
                        clarified: true,
                    } => {
                        format!("{path} in its package, named in about.toml")
                    }
                    Origin::Upstream {
                        repository,
                        commit,
                        path,
                    } => format!(
                        "its package holds no license file; this is {path} of {repository} at \
                         commit {commit}"
                    ),
                    Origin::UpstreamBeside {
                        repository,
                        commit,
                        path,
                        texts: false,
                    } => format!(
                        "its package holds no license text; this is {path} of {repository} at \
                         commit {commit}"
                    ),
                    Origin::UpstreamBeside {
                        repository,
                        commit,
                        path,
                        texts: true,
                    } => format!(
                        "this is {path} of {repository} at commit {commit}, which its package \
                         does not hold"
                    ),
                };
                format!("  {} {}: {from}", krate.name, krate.version)
            })
            .collect();
        lines.dedup();
        for line in lines {
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str(BLOCK_RULE);
        out.push_str("\n\n");
        out.push_str(text);
        if !text.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// Each crate of a `THIRD-PARTY-NOTICES` text and the texts it ships, read
/// back from its blocks: for `--check`, to name the crates that differ.
fn crates_by_text(notices: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut by: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut users: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut in_users = false;
    let mut flush = |users: &mut Vec<String>, text: &mut String| {
        for user in users.drain(..) {
            by.entry(user).or_default().insert(text.clone());
        }
        text.clear();
    };
    for line in notices.split_inclusive('\n') {
        let bare = line.trim_end_matches('\n');
        if bare.starts_with("==== text ") && bare.ends_with(" ====") {
            flush(&mut users, &mut text);
            in_users = true;
        } else if in_users && bare == BLOCK_RULE {
            in_users = false;
        } else if in_users {
            if let Some((krate, _)) = bare.trim_start().split_once(':') {
                users.push(krate.to_owned());
            }
        } else if !users.is_empty() {
            text.push_str(line);
        }
    }
    flush(&mut users, &mut text);
    by
}

/// Each crate of a `THIRD-PARTY-NOTICES` text and the lines the file has
/// for it above its texts (where each text comes from).
fn crate_lines(notices: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut by: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_users = false;
    for line in notices.lines() {
        if line.starts_with("==== text ") && line.ends_with(" ====") {
            in_users = true;
        } else if in_users && line == BLOCK_RULE {
            in_users = false;
        } else if in_users && let Some((krate, said)) = line.trim_start().split_once(':') {
            by.entry(krate.to_owned())
                .or_default()
                .insert(said.trim().to_owned());
        }
    }
    by
}

/// The crates whose index line, texts, or lines above their texts differ
/// between `committed` and `generated`.
fn differing_crates(committed: &str, generated: &str) -> Vec<String> {
    // The index is the part before the texts; a text may hold ", under ".
    let index = |text: &str| -> BTreeMap<String, String> {
        let crates = text.split("\nTexts\n-----\n").next().unwrap_or_default();
        crates
            .lines()
            .filter_map(|line| {
                let (krate, license) = line.split_once(", under ")?;
                Some((krate.to_owned(), license.to_owned()))
            })
            .collect()
    };
    let (old_index, new_index) = (index(committed), index(generated));
    let (old_texts, new_texts) = (crates_by_text(committed), crates_by_text(generated));
    let (old_lines, new_lines) = (crate_lines(committed), crate_lines(generated));
    let mut names: BTreeSet<&String> = old_index.keys().chain(new_index.keys()).collect();
    names.extend(old_texts.keys().chain(new_texts.keys()));
    let mut out = Vec::new();
    for name in names {
        let (old, new) = (old_index.get(name), new_index.get(name));
        let line = match (old, new) {
            (None, Some(license)) => Some(format!("{name}: missing (under {license})")),
            (Some(_), None) => Some(format!("{name}: in the file, not in the closure")),
            (Some(a), Some(b)) if a != b => Some(format!("{name}: under {a} in the file, {b} now")),
            _ if old_texts.get(name) != new_texts.get(name) => {
                Some(format!("{name}: its texts differ"))
            }
            _ if old_lines.get(name) != new_lines.get(name) => {
                Some(format!("{name}: what the file says of its texts differs"))
            }
            _ => None,
        };
        out.extend(line);
    }
    out
}

/// Builds `THIRD-PARTY-NOTICES` for the repository at `root`, or says why
/// it cannot.
fn generate(root: &Path) -> Result<String, Vec<String>> {
    let text = fs::read_to_string(root.join("about.toml"))
        .map_err(|e| vec![format!("cannot read about.toml: {e}")])?;
    let about = read_about(&text).map_err(|e| vec![e])?;
    let part = cargo_about_part(&text).map_err(|e| vec![e])?;
    let out = root.join("target").join("notices");
    fs::create_dir_all(&out).map_err(|e| vec![format!("cannot create {}: {e}", out.display())])?;
    let config = out.join("about.toml");
    fs::write(&config, part)
        .map_err(|e| vec![format!("cannot write {}: {e}", config.display())])?;
    let mut listed = cargo_about(root, &config, &out).map_err(|e| vec![e])?;
    add_image_roots(root, &mut listed).map_err(|e| vec![e])?;
    let mut problems = Vec::new();
    let mut crates = Vec::new();
    for ((name, version), entry) in &listed {
        let id = format!("{name} {version}");
        let mapped = about
            .upstream
            .iter()
            .any(|u| u.krate == *name && u.version == *version);
        // cargo-about fills in the Apache-2.0 text for a crate named as taken
        // under it with no text of its own; the notices print none for it.
        let unwritten = about
            .apache_without_text
            .contains(&(name.clone(), version.clone()));
        if entry.filled_in && !mapped && !unwritten && !about.clarify.contains_key(name) {
            problems.push(format!(
                "{id}: cargo-about found none of its license texts in its files and filled one \
                 in; name the file in a clarification in about.toml, or give its upstream text"
            ));
        }
        match crate_texts(root, &entry.dir, &about) {
            Ok(texts) => {
                let ours: BTreeSet<String> = licenses_of(&texts.taken)
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                if !mapped && ours != entry.ids {
                    problems.push(format!(
                        "{id}: taken under {}, and cargo-about took it under {}",
                        texts.taken,
                        entry.ids.iter().cloned().collect::<Vec<_>>().join(" AND ")
                    ));
                }
                if (texts.name.as_str(), texts.version.as_str())
                    != (name.as_str(), version.as_str())
                {
                    problems.push(format!(
                        "{id}: its package at {} says {} {}",
                        entry.dir.display(),
                        texts.name,
                        texts.version
                    ));
                }
                crates.push(texts);
            }
            Err(found) => problems.extend(found),
        }
    }
    for (krate, version) in &about.apache_without_text {
        if !listed.contains_key(&(krate.clone(), version.clone())) {
            problems.push(format!(
                "about.toml names {krate} {version} as taken under {UNWRITTEN_LICENSE} with no \
                 text of its own, and no shipped binary contains it: remove the entry, or renew \
                 it for the version the lock has"
            ));
        }
    }
    for entry in &about.upstream {
        if !listed.contains_key(&(entry.krate.clone(), entry.version.clone())) {
            problems.push(format!(
                "about.toml has an upstream text for {} {}, which no shipped binary contains: \
                 remove the entry, and its file if nothing else uses it",
                entry.krate, entry.version
            ));
        }
    }
    let apache_text = crates
        .iter()
        .flat_map(|c| &c.texts)
        .any(|t| t.license == UNWRITTEN_LICENSE && texts_in(&t.text).contains(UNWRITTEN_LICENSE));
    let unwritten = crates.iter().filter(|c| {
        c.texts
            .iter()
            .any(|t| matches!(t.origin, Origin::Unwritten { .. }))
    });
    for krate in unwritten {
        if !apache_text {
            problems.push(format!(
                "{} {}: taken under {UNWRITTEN_LICENSE} with no text of its own, and no other \
                 crate ships an {UNWRITTEN_LICENSE} text to point it to",
                krate.name, krate.version
            ));
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    // The file made is held to what criterion 2 asks of the committed one:
    // every crate of the closure once, in order, and nothing else.
    let notices = render(&crates);
    let closure: Vec<(&str, &str)> = listed
        .keys()
        .map(|(name, version)| (name.as_str(), version.as_str()))
        .collect();
    let untrue = notices_problems(&closure, &notices);
    if untrue.is_empty() {
        Ok(notices)
    } else {
        Err(untrue)
    }
}

/// `cargo xtask package notices [--check]`: writes `THIRD-PARTY-NOTICES`
/// at `root`, or, with `check`, compares it with the committed file and
/// names the crates that differ.
pub fn run(root: &Path, check: bool) -> ExitCode {
    let generated = match generate(root) {
        Ok(generated) => generated,
        Err(problems) => {
            eprintln!("error: THIRD-PARTY-NOTICES cannot be made:");
            for problem in problems {
                eprintln!("  {problem}");
            }
            return ExitCode::FAILURE;
        }
    };
    let path = root.join(crate::package::THIRD_PARTY_NOTICES);
    if check {
        let committed = fs::read_to_string(&path).unwrap_or_default();
        if committed == generated {
            println!("ok   THIRD-PARTY-NOTICES is what Cargo.lock and about.toml make");
            return ExitCode::SUCCESS;
        }
        eprintln!(
            "FAIL THIRD-PARTY-NOTICES is not what Cargo.lock and about.toml make; run \
             `cargo xtask package notices` and commit it. The crates that differ:"
        );
        let differing = differing_crates(&committed, &generated);
        if differing.is_empty() {
            eprintln!("  none: the text around the crates differs (its header or layout)");
        }
        for line in differing {
            eprintln!("  {line}");
        }
        return ExitCode::FAILURE;
    }
    match fs::write(&path, generated) {
        Ok(()) => {
            println!("wrote {}", path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: cannot write {}: {error}", path.display());
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(license: &str, path: &str, text: &str) -> Text {
        Text {
            license: license.to_owned(),
            origin: Origin::Own {
                path: path.to_owned(),
                clarified: false,
            },
            text: text.to_owned(),
        }
    }

    fn krate(name: &str, version: &str, taken: &str, texts: Vec<Text>) -> CrateTexts {
        CrateTexts {
            name: name.to_owned(),
            version: version.to_owned(),
            taken: taken.to_owned(),
            texts,
        }
    }

    /// The index lines of a rendered `THIRD-PARTY-NOTICES`.
    fn index(notices: &str) -> Vec<&str> {
        let (_, after) = notices
            .split_once("\nCrates\n------\n\n")
            .expect("the index");
        let (lines, _) = after.split_once("\n\nTexts\n-----\n").expect("the texts");
        lines.lines().collect()
    }

    /// #451, the render (the architect's answer 8091232157): the header
    /// says how the file is made, from what, and that it is never edited by
    /// hand.
    #[test]
    fn exe_005_the_notices_header_says_how_the_file_is_made() {
        let notices = render(&[]);
        assert!(notices.starts_with("THIRD-PARTY-NOTICES\n\n"), "{notices}");
        for words in [
            "generated by `cargo xtask package notices`",
            "from Cargo.lock and\nabout.toml",
            "with cargo-about 0.9.3",
            "Never edit this file by\nhand",
        ] {
            assert!(notices.contains(words), "the header lacks {words:?}");
        }
        assert_eq!(
            CARGO_ABOUT_VERSION, "0.9.3",
            "the header names the version run"
        );
    }

    /// #451, the render: one index line per crate, by name, then version,
    /// both compared as text, whatever order the crates come in.
    #[test]
    fn exe_005_the_notices_list_each_crate_by_name_then_version() {
        let mit = || vec![own("MIT", "LICENSE", "MIT License\n")];
        let crates = [
            krate("zeta", "1.0.0", "MIT", mit()),
            krate("alpha", "2.0.0", "MIT", mit()),
            krate("alpha", "10.0.0", "MIT", mit()),
            krate("alpha-b", "1.0.0", "MIT", mit()),
        ];
        let notices = render(&crates);
        assert_eq!(
            index(&notices),
            [
                "alpha 10.0.0, under MIT",
                "alpha 2.0.0, under MIT",
                "alpha-b 1.0.0, under MIT",
                "zeta 1.0.0, under MIT",
            ]
        );
        let mut reversed = crates.to_vec();
        reversed.reverse();
        assert_eq!(render(&reversed), notices, "the input order shows");
    }

    /// #451, the render: a text shipped by several crates is in the file
    /// once, below the list of the crates that ship it and where each takes
    /// it from; blocks go in the order of their first crate.
    #[test]
    fn exe_005_the_notices_hold_each_text_once_below_its_crates() {
        let shared = "MIT License\n\nCopyright (c) The Authors\n";
        let crates = [
            krate(
                "b-crate",
                "1.0.0",
                "MIT",
                vec![own("MIT", "LICENSE-MIT", shared)],
            ),
            krate(
                "a-crate",
                "1.0.0",
                "MIT",
                vec![own("MIT", "LICENSE", shared)],
            ),
            krate(
                "c-crate",
                "0.2.0",
                "Apache-2.0",
                vec![Text {
                    license: "Apache-2.0".to_owned(),
                    origin: Origin::Own {
                        path: "LICENSE.txt".to_owned(),
                        clarified: true,
                    },
                    text: "Apache License\nVersion 2.0".to_owned(),
                }],
            ),
            krate(
                "d-crate",
                "3.0.0",
                "MIT",
                vec![Text {
                    license: "MIT".to_owned(),
                    origin: Origin::Upstream {
                        repository: "owner/repo".to_owned(),
                        commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                        path: "LICENSE".to_owned(),
                    },
                    text: shared.to_owned(),
                }],
            ),
        ];
        let notices = render(&crates);
        assert_eq!(notices.matches(shared).count(), 1, "{notices}");
        let first = format!(
            "{}\n  a-crate 1.0.0: LICENSE in its package\n  b-crate 1.0.0: LICENSE-MIT in its \
             package\n  d-crate 3.0.0: its package holds no license file; this is LICENSE of \
             owner/repo at commit 0123456789abcdef0123456789abcdef01234567\n{BLOCK_RULE}\n\n\
             {shared}",
            block_line(1, 2, "MIT")
        );
        let second = format!(
            "{}\n  c-crate 0.2.0: LICENSE.txt in its package, named in about.toml\n\
             {BLOCK_RULE}\n\nApache License\nVersion 2.0\n",
            block_line(2, 2, "Apache-2.0")
        );
        let at = |block: &str| {
            notices
                .find(block)
                .unwrap_or_else(|| panic!("{block}\n---\n{notices}"))
        };
        assert!(at(&first) < at(&second));
        assert!(
            notices.ends_with(&second),
            "a text with no newline at its end gets one"
        );
    }

    const MIT_TEXT: &str = "MIT License\n\nCopyright (c) 2026 The Authors\n\n\
        Permission is hereby granted, free of charge, to any person obtaining a copy of this \
        software and associated documentation files (the \"Software\"), to deal in the Software \
        without restriction, including without limitation the rights to use, copy, modify, \
        merge, publish, distribute, sublicense, and/or sell copies of the Software, and to \
        permit persons to whom the Software is furnished to do so, subject to the following \
        conditions:\n\nThe above copyright notice and this permission notice shall be included \
        in all copies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED \
        \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED.\n";

    /// A made-up crate's package in `dir`, under `license`, with `files`.
    fn made_up_crate(dir: &Path, name: &str, license: &str, files: &[(&str, &str)]) -> PathBuf {
        let crate_dir = dir.join(format!("{name}-0.1.0"));
        fs::create_dir_all(&crate_dir).expect("the crate's directory");
        fs::write(
            crate_dir.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nlicense = \"{license}\"\n"),
        )
        .expect("Cargo.toml");
        for (path, text) in files {
            fs::write(crate_dir.join(path), text).expect("a license file");
        }
        crate_dir
    }

    const MIT_OR_APACHE: &str = "accepted = [\"MIT\", \"Apache-2.0\"]\n";

    /// A packaged license file that holds no license text never counts as
    /// a text (the architect's answers 8091877346 and 8098896493 on #451).
    /// Here it is the crate's only file for the license it is taken under,
    /// so the generation fails, naming the crate, the license and the file:
    /// a file whose whole content is a relative path, a link written out as
    /// text (sqlx-core 0.9.0's LICENSE-APACHE is `../../LICENSE-APACHE`).
    /// The path is longer than 256 bytes, so the length rule does not decide
    /// it.
    #[test]
    fn exe_005_a_license_file_that_is_a_relative_path_holds_no_text() {
        let dir = tempfile::tempdir().expect("a crates directory");
        let link = format!("{}LICENSE-APACHE\n", "../".repeat(90));
        assert!(link.len() > 256);
        let whole = made_up_crate(
            dir.path(),
            "whole",
            "MIT OR Apache-2.0",
            &[("LICENSE-MIT", MIT_TEXT)],
        );
        assert_eq!(
            crate_license_problems(&whole, MIT_OR_APACHE),
            Vec::<String>::new()
        );
        let linked = made_up_crate(
            dir.path(),
            "linked",
            "Apache-2.0",
            &[("LICENSE-APACHE", &link)],
        );
        let problems = crate_license_problems(&linked, MIT_OR_APACHE);
        assert!(
            problems.iter().any(|p| p.starts_with("linked 0.1.0: ")
                && p.contains("no text of Apache-2.0")
                && p.contains("LICENSE-APACHE")
                && p.contains("relative path")),
            "{problems:?}"
        );
    }

    /// The same rule's other shape: a license file shorter than 256 bytes
    /// holds no license text, whatever words it has. Here the words are
    /// MIT-0's grant, which would otherwise be read as that license's
    /// text, and the file is the crate's only one for MIT-0, the license
    /// it is taken under.
    #[test]
    fn exe_005_a_license_file_under_256_bytes_holds_no_text() {
        let dir = tempfile::tempdir().expect("a crates directory");
        let short = "Permission is hereby granted, free of charge, to any person obtaining a \
                     copy of this software, to deal in it without restriction.\n";
        assert!(short.len() < 256);
        assert!(texts_in(short).contains("MIT-0"), "the words are MIT-0's");
        let crate_dir = made_up_crate(dir.path(), "short", "MIT-0", &[("LICENSE", short)]);
        let problems = crate_license_problems(&crate_dir, "accepted = [\"MIT-0\"]\n");
        assert!(
            problems.iter().any(|p| p.starts_with("short 0.1.0: ")
                && p.contains("no text of MIT-0")
                && p.contains("LICENSE")
                && p.contains(&format!("{} bytes", short.len()))),
            "{problems:?}"
        );
    }

    /// A statement beside a whole text passes (8098896493 on #451): the
    /// `COPYING` shape, a short file that says where the license is, next
    /// to the file that holds it. The statement is no text, and it is not
    /// needed.
    #[test]
    fn exe_005_a_statement_beside_a_whole_text_passes() {
        let dir = tempfile::tempdir().expect("a crates directory");
        let statement = "This project is licensed under the MIT license: see LICENSE-MIT.\n";
        assert!(statement.len() < 256);
        let crate_dir = made_up_crate(
            dir.path(),
            "stated",
            "MIT",
            &[("COPYING", statement), ("LICENSE-MIT", MIT_TEXT)],
        );
        assert_eq!(
            crate_license_problems(&crate_dir, MIT_OR_APACHE),
            Vec::<String>::new()
        );
    }

    /// A clarification that pins a file with no license text fails: the
    /// file would be printed as the license (8098896493 on #451).
    #[test]
    fn exe_005_a_clarification_that_names_a_file_with_no_text_fails() {
        let dir = tempfile::tempdir().expect("a crates directory");
        let crate_dir = made_up_crate(
            dir.path(),
            "pinned",
            "MIT",
            &[("LICENSE", "../../LICENSE-MIT\n")],
        );
        let sum = sha256_hex(&crate_dir.join("LICENSE")).expect("the file's sha256");
        let about = format!(
            "accepted = [\"MIT\"]\n\n[pinned.clarify]\nlicense = \"MIT\"\n\
             [[pinned.clarify.files]]\npath = \"LICENSE\"\nlicense = \"MIT\"\nchecksum = \"{sum}\"\n"
        );
        let problems = crate_license_problems(&crate_dir, &about);
        assert!(
            problems.iter().any(|p| p.starts_with("pinned 0.1.0: ")
                && p.contains("clarification names LICENSE")
                && p.contains("holds no license text")),
            "{problems:?}"
        );
    }

    /// Enough of Apache-2.0's text for [`texts_in`] to name it.
    const APACHE_TEXT: &str = "\n                                 Apache License\n\
        Version 2.0, January 2004\n                        http://www.apache.org/licenses/\n\n\
        TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n\n\
        1. Definitions.\n\n\"License\" shall mean the terms and conditions for use, \
        reproduction, and distribution as defined by Sections 1 through 9 of this document.\n";

    /// dunce's shape: a crate that offers `CC0-1.0 OR MIT-0 OR Apache-2.0`
    /// and packages the text of CC0-1.0 alone.
    fn dunce_like(dir: &Path, name: &str, extra: &[(&str, &str)]) -> PathBuf {
        let cc0 = "Creative Commons Legal Code\n\nCC0 1.0 Universal\n\n".repeat(8);
        let mut files = vec![("LICENSE", cc0.as_str())];
        files.extend_from_slice(extra);
        made_up_crate(dir, name, "CC0-1.0 OR MIT-0 OR Apache-2.0", &files)
    }

    /// A crate taken by an `[[upstream]]` entry, `name` 0.1.0 under MIT
    /// from github.com/o/n at one commit, with `files` in its package, and
    /// the repository's MIT text kept below `root`; with the about.toml
    /// text that maps it.
    fn upstream_crate(
        root: &Path,
        dir: &Path,
        name: &str,
        files: &[(&str, &str)],
    ) -> (PathBuf, String) {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let crate_dir = dir.join(format!("{name}-0.1.0"));
        fs::create_dir_all(&crate_dir).expect("the crate's directory");
        fs::write(
            crate_dir.join("Cargo.toml"),
            format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nlicense = \"MIT\"\n\
                 repository = \"https://github.com/o/n\"\n"
            ),
        )
        .expect("Cargo.toml");
        fs::write(
            crate_dir.join(FROM_VCS_INFO),
            format!("{{\"git\": {{\"sha1\": \"{commit}\"}}, \"path_in_vcs\": \"\"}}"),
        )
        .expect("its .cargo_vcs_info.json");
        for (path, text) in files {
            let path = crate_dir.join(path);
            fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
            fs::write(path, text).expect("a file of the package");
        }
        let kept = root
            .join(UPSTREAM_DIR)
            .join("o/n")
            .join(commit)
            .join("LICENSE");
        fs::create_dir_all(kept.parent().expect("a parent")).expect("the upstream directory");
        fs::write(&kept, MIT_TEXT).expect("the upstream text");
        let sum = sha256_hex(&kept).expect("its sha256");
        let about = format!(
            "accepted = [\"MIT\", \"Apache-2.0\"]\n\n[[upstream]]\ncrate = \"{name}\"\n\
             version = \"0.1.0\"\nrepository = \"https://github.com/o/n\"\ncommit = \"{commit}\"\n\
             from = \"{FROM_VCS_INFO}\"\npath = \"LICENSE\"\nlicense = \"MIT\"\nsha256 = \"{sum}\"\n"
        );
        (crate_dir, about)
    }

    /// The upstream crate `name` whose package holds `LICENSE` with `text`:
    /// the problems `crate_texts` gives it.
    fn upstream_problems(name: &str, text: &str) -> Vec<String> {
        let root = tempfile::tempdir().expect("a repository root");
        let dir = tempfile::tempdir().expect("a crates directory");
        let (crate_dir, about) =
            upstream_crate(root.path(), dir.path(), name, &[("LICENSE", text)]);
        crate_texts(root.path(), &crate_dir, &read_about(&about).expect("about")).expect_err(name)
    }

    /// The tester's read of 02fd526a, finding 1 (the architect's ruling
    /// 8107898561 on #547): an upstream crate whose package holds the very
    /// text about.toml keeps for it fails, naming the crate and the file:
    /// the entry is not needed.
    #[test]
    fn exe_005_an_upstream_crate_whose_package_holds_the_kept_text_fails() {
        let problems = upstream_problems("same", MIT_TEXT);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("same 0.1.0: its package holds LICENSE, ")
                    && p.contains("remove the upstream entry")),
            "{problems:?}"
        );
    }

    /// The same finding: an upstream crate whose package holds a text of no
    /// license the generator knows fails, naming the crate and the file and
    /// asking for a clarification.
    #[test]
    fn exe_005_an_upstream_crate_whose_package_holds_an_unknown_text_fails() {
        let unknown = "These words grant nothing a reader of licenses would know. ".repeat(8);
        let problems = upstream_problems("unknown", &unknown);
        assert!(
            problems.iter().any(
                |p| p.starts_with("unknown 0.1.0: its package holds LICENSE, ")
                    && p.contains("name its license in a clarification")
            ),
            "{problems:?}"
        );
    }

    /// The reviewer's read of 2be87cad, finding 3 (the architect's ruling
    /// 8107511683 on #547): a crate taken by an upstream entry is described
    /// by what its package holds. A license file of its package that holds
    /// a text is listed, with its text, under every license it holds
    /// (ty_vendored's `vendor/typeshed/LICENSE`: Apache-2.0 and MIT), and
    /// the crate is not said to hold none. A package of link files alone
    /// "holds no license text" (sqlx-core, sqlx-sqlite); only a package
    /// with no license file "holds no license file".
    #[test]
    fn exe_005_an_upstream_crate_is_described_by_what_its_package_holds() {
        let root = tempfile::tempdir().expect("a repository root");
        let dir = tempfile::tempdir().expect("a crates directory");
        let typeshed = format!("{APACHE_TEXT}\n{MIT_TEXT}");
        let made = |name: &str, files: &[(&str, &str)]| {
            let (crate_dir, about) = upstream_crate(root.path(), dir.path(), name, files);
            let texts = crate_texts(root.path(), &crate_dir, &read_about(&about).expect("about"))
                .unwrap_or_else(|problems| panic!("{name}: {problems:?}"));
            render(&[texts])
        };
        let notices = made("vendored", &[("vendor/typeshed/LICENSE", &typeshed)]);
        let lines: Vec<&str> = notices.lines().collect();
        let listed = lines
            .iter()
            .position(|line| *line == "  vendored 0.1.0: vendor/typeshed/LICENSE in its package")
            .unwrap_or_else(|| panic!("typeshed's LICENSE is not listed:\n{notices}"));
        let header = lines[..listed]
            .iter()
            .rev()
            .find(|line| line.starts_with(BLOCK_RULE))
            .expect("its block's line");
        assert!(
            header.contains("Apache-2.0") && header.contains("MIT"),
            "{header}"
        );
        assert!(
            !notices.contains("holds no license file")
                && !notices.contains("holds no license text"),
            "{notices}"
        );
        assert!(
            notices.contains("  vendored 0.1.0: ")
                && notices.contains("LICENSE of https://github.com/o/n"),
            "{notices}"
        );
        let notices = made("linked", &[("LICENSE-MIT", "../../LICENSE-MIT\n")]);
        assert!(
            notices.contains("  linked 0.1.0: its package holds no license text; "),
            "{notices}"
        );
        let notices = made("bare", &[]);
        assert!(
            notices.contains("  bare 0.1.0: its package holds no license file; "),
            "{notices}"
        );
    }

    /// The architect's ruling 8107511683 on #547, a note of the reviewer's
    /// read: a crate named as taken under Apache-2.0 with no text of its
    /// own must hold no `COPYRIGHT` file either, since its copyright lines
    /// would be lost without a word. It fails by name, as with a `NOTICE`.
    #[test]
    fn exe_005_a_crate_named_as_taken_under_apache_with_a_copyright_file_fails() {
        let dir = tempfile::tempdir().expect("a crates directory");
        let crate_dir = dunce_like(
            dir.path(),
            "copyrighted",
            &[("COPYRIGHT", "Copyright 2026 Someone\n")],
        );
        let about = "accepted = [\"MIT\", \"Apache-2.0\", \"MIT-0\"]\n\n\
                     [[apache-without-text]]\ncrate = \"copyrighted\"\nversion = \"0.1.0\"\n";
        let problems = crate_license_problems(&crate_dir, about);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("copyrighted 0.1.0: ") && p.contains("COPYRIGHT")),
            "{problems:?}"
        );
    }

    /// A crate named in about.toml as taken under Apache-2.0 with no text
    /// of its own (an `[[apache-without-text]]` entry for its name and
    /// version, the architect's answer 8098896493 on #451) is taken under
    /// it, offered licenses in its index line, and points to the
    /// Apache-2.0 text another crate ships. No text is filled in for it.
    /// The entry is in the part of about.toml cargo-about is never given:
    /// cargo-about 0.9.3 refuses a clarification that names no file.
    #[test]
    fn exe_005_a_crate_named_as_taken_under_apache_with_no_text_points_to_its_text() {
        let dir = tempfile::tempdir().expect("a crates directory");
        let crate_dir = dunce_like(dir.path(), "named", &[]);
        let about = "accepted = [\"MIT\", \"Apache-2.0\", \"MIT-0\"]\n\n\
                     [[apache-without-text]]\ncrate = \"named\"\nversion = \"0.1.0\"\n";
        let part = cargo_about_part(about).expect("about.toml's part for cargo-about");
        assert!(part.contains("accepted"), "{part}");
        assert!(!part.contains("apache-without-text"), "{part}");
        assert_eq!(
            crate_license_problems(&crate_dir, about),
            Vec::<String>::new()
        );
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let named = crate_texts(&root, &crate_dir, &read_about(about).expect("about.toml"))
            .expect("the named crate's texts");
        let other = krate(
            "other",
            "1.0.0",
            "Apache-2.0",
            vec![own("Apache-2.0", "LICENSE-APACHE", APACHE_TEXT)],
        );
        let notices = render(&[named, other]);
        assert_eq!(
            index(&notices),
            [
                "named 0.1.0, under Apache-2.0 (offered as CC0-1.0 OR MIT-0 OR Apache-2.0)",
                "other 1.0.0, under Apache-2.0",
            ]
        );
        let block = format!(
            "{}\n  named 0.1.0: its package holds no Apache-2.0 text; it offers CC0-1.0 OR MIT-0 \
             OR Apache-2.0 and is taken under Apache-2.0, named in about.toml\n  other 1.0.0: \
             LICENSE-APACHE in its package\n{BLOCK_RULE}\n\n{APACHE_TEXT}",
            block_line(1, 1, "Apache-2.0")
        );
        assert!(notices.contains(&block), "{notices}");
        assert!(!notices.contains("Creative Commons"), "{notices}");
    }

    /// The other half: a crate with no text of the license it is taken
    /// under fails by name unless about.toml names it, a NOTICE file alone
    /// included, and a named crate whose package holds a NOTICE fails too,
    /// since Apache-2.0 asks for that file to go with the work.
    #[test]
    fn exe_005_a_crate_with_no_text_is_taken_under_apache_only_when_named() {
        let dir = tempfile::tempdir().expect("a crates directory");
        let accepted = "accepted = [\"MIT\", \"Apache-2.0\", \"MIT-0\"]\n";
        let plain = made_up_crate(dir.path(), "plain", "Apache-2.0", &[]);
        let problems = crate_license_problems(&plain, accepted);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("plain 0.1.0: ") && p.contains("no text of Apache-2.0")),
            "{problems:?}"
        );
        let noticed_only = made_up_crate(
            dir.path(),
            "noticed-only",
            "Apache-2.0",
            &[("NOTICE", "noticed-only\nCopyright 2026 Someone\n")],
        );
        let problems = crate_license_problems(&noticed_only, accepted);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("noticed-only 0.1.0: ")
                    && p.contains("no text of Apache-2.0")),
            "a NOTICE is not the license's text: {problems:?}"
        );
        let unnamed = dunce_like(dir.path(), "unnamed", &[]);
        let problems = crate_license_problems(&unnamed, accepted);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("unnamed 0.1.0: ") && p.contains("no text of Apache-2.0")),
            "{problems:?}"
        );
        let noticed = dunce_like(
            dir.path(),
            "noticed",
            &[("NOTICE", "noticed\nCopyright 2026 Someone\n")],
        );
        let about = format!(
            "{accepted}\n[[apache-without-text]]\ncrate = \"noticed\"\nversion = \"0.1.0\"\n"
        );
        let problems = crate_license_problems(&noticed, &about);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("noticed 0.1.0: ") && p.contains("NOTICE")),
            "{problems:?}"
        );
        // Named for another version, it is not named: a version bump is
        // seen in the pull request, as an upstream entry's is.
        let about = format!(
            "{accepted}\n[[apache-without-text]]\ncrate = \"unnamed\"\nversion = \"0.0.9\"\n"
        );
        let problems = crate_license_problems(&unnamed, &about);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("unnamed 0.1.0: ") && p.contains("Apache-2.0")),
            "{problems:?}"
        );
    }

    /// `notices --check` also names a crate whose line above a text
    /// changed while the text did not (the reviewer's finding 3 turned
    /// sqlx-core's "holds no license file" into "holds no license text";
    /// `--check` named no crate for it).
    #[test]
    fn exe_005_the_check_names_a_crate_whose_line_above_a_text_differs() {
        let crates = [
            krate(
                "one",
                "1.0.0",
                "MIT",
                vec![own("MIT", "LICENSE", "MIT one\n")],
            ),
            krate(
                "two",
                "1.0.0",
                "MIT",
                vec![own("MIT", "LICENSE", "MIT two\n")],
            ),
        ];
        let committed = render(&crates);
        let mut changed = crates.to_vec();
        changed[1].texts[0].origin = Origin::Own {
            path: "LICENSE-MIT".to_owned(),
            clarified: false,
        };
        assert_eq!(
            differing_crates(&committed, &render(&changed)),
            ["two 1.0.0: what the file says of its texts differs"]
        );
    }

    /// #451, `notices --check`: a file that differs names the crates whose
    /// texts differ, not the whole file.
    #[test]
    fn exe_005_the_check_names_the_crates_whose_texts_differ() {
        let crates = [
            krate(
                "one",
                "1.0.0",
                "MIT",
                vec![own("MIT", "LICENSE", "MIT one\n")],
            ),
            krate(
                "two",
                "1.0.0",
                "MIT",
                vec![own("MIT", "LICENSE", "MIT two\n")],
            ),
        ];
        let committed = render(&crates);
        let mut changed = crates.to_vec();
        changed[1].texts[0].text = "MIT two, changed\n".to_owned();
        assert_eq!(
            differing_crates(&committed, &render(&changed)),
            ["two 1.0.0: its texts differ"]
        );
        assert!(differing_crates(&committed, &committed).is_empty());
    }
}
