//! Changelog fragments (docs/engineering/workflow.md, "Definition of done").
//!
//! Each pull request that changes `crates/` adds `changelog.d/<issue>-<slug>.md`
//! instead of editing `CHANGELOG.md`, so pull requests never conflict over the
//! changelog. `cargo xtask changelog --release` moves the fragments into
//! `CHANGELOG.md` under the workspace version and deletes them.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::package::VERSION;

/// Where fragments live, relative to the workspace root.
const DIR: &str = "changelog.d";
/// The one file in [`DIR`] that is not a fragment.
const README: &str = "README.md";
pub(crate) const CHANGELOG: &str = "CHANGELOG.md";
/// Section headings a fragment may use, in the order a release lists them.
const KINDS: &[&str] = &["Added", "Changed", "Fixed", "Security"];

/// One parsed fragment file.
#[derive(Debug, PartialEq, Eq)]
struct Fragment {
    issue: u64,
    slug: String,
    /// Per section (an index into [`KINDS`]), its entries as written.
    sections: Vec<(usize, Vec<String>)>,
}

/// `cargo xtask changelog --check [--base <rev>]`: every fragment is valid;
/// with `base`, a change to `crates/` since `base` adds or edits a fragment.
pub fn check(root: &Path, base: Option<&str>) -> ExitCode {
    let fragments = match load(root) {
        Ok(fragments) => fragments,
        Err(errors) => return report(&errors),
    };
    if let Some(base) = base {
        let changed = match changed_since(root, base) {
            Ok(changed) => changed,
            Err(error) => return report(&[error]),
        };
        if touches_crates(&changed) && !adds_fragment(&changed) {
            return report(&[format!(
                "this change touches crates/ but adds no changelog fragment: add \
                 {DIR}/<issue>-<slug>.md as {DIR}/{README} describes"
            )]);
        }
    }
    println!("{DIR}: {} valid fragment(s)", fragments.len());
    ExitCode::SUCCESS
}

/// `cargo xtask changelog --release [--date <YYYY-MM-DD>]`: adds a section for
/// the workspace version to `CHANGELOG.md` from the fragments, then deletes
/// them. The date defaults to today (UTC).
pub fn release(root: &Path, date: Option<&str>) -> ExitCode {
    let date = match date {
        Some(date) if is_date(date) => date.to_owned(),
        Some(date) => return report(&[format!("`{date}` is not a date as YYYY-MM-DD")]),
        None => today_utc(),
    };
    let (updated, fragments) = match released(root, VERSION, &date) {
        Ok(released) => released,
        Err(errors) => return report(&errors),
    };
    if let Err(error) = fs::write(root.join(CHANGELOG), updated) {
        return report(&[format!("cannot write {CHANGELOG}: {error}")]);
    }
    for file in &fragments {
        if let Err(error) = fs::remove_file(file) {
            return report(&[format!("cannot delete {}: {error}", file.display())]);
        }
    }
    println!(
        "{CHANGELOG}: added {VERSION} ({date}) from {} fragment(s), and deleted them",
        fragments.len()
    );
    ExitCode::SUCCESS
}

/// `CHANGELOG.md` with a section for `version` made of the fragments, and the
/// fragments' files, which go. Nothing is written.
pub(crate) fn released(
    root: &Path,
    version: &str,
    date: &str,
) -> Result<(String, Vec<PathBuf>), Vec<String>> {
    if !is_date(date) {
        return Err(vec![format!("`{date}` is not a date as YYYY-MM-DD")]);
    }
    let fragments = load(root)?;
    if fragments.is_empty() {
        return Err(vec![format!("{DIR} has no fragments: nothing to release")]);
    }
    let text = fs::read_to_string(root.join(CHANGELOG))
        .map_err(|error| vec![format!("cannot read {CHANGELOG}: {error}")])?;
    let section = assemble(version, date, fragments.iter().map(|(_, f)| f));
    let updated = insert(&text, version, &section).map_err(|error| vec![error])?;
    Ok((
        updated,
        fragments.into_iter().map(|(file, _)| file).collect(),
    ))
}

/// The text under the heading of `version` in `CHANGELOG.md`: a release's
/// notes. GitHub takes at most 125,000 characters, so a longer one is a link.
pub(crate) fn section_of(root: &Path, version: &str) -> Result<String, String> {
    let text = fs::read_to_string(root.join(CHANGELOG))
        .map_err(|error| format!("cannot read {CHANGELOG}: {error}"))?;
    let heading = format!("## [{version}]");
    let mut lines = text.lines().skip_while(|line| !line.starts_with(&heading));
    lines
        .next()
        .ok_or_else(|| format!("{CHANGELOG} has no section for {version}"))?;
    let section: Vec<&str> = lines.take_while(|line| !line.starts_with("## ")).collect();
    let section = section.join("\n").trim().to_owned();
    if section.is_empty() {
        return Err(format!("{CHANGELOG} says nothing of {version}"));
    }
    if section.chars().count() > 100_000 {
        return Ok(format!(
            "What changed: [{CHANGELOG}]\
             (https://github.com/shihabshahrier/callgate/blob/v{version}/{CHANGELOG}).\n"
        ));
    }
    Ok(section + "\n")
}

fn report(errors: &[String]) -> ExitCode {
    for error in errors {
        eprintln!("error: {error}");
    }
    ExitCode::FAILURE
}

/// Every fragment in [`DIR`], ordered by issue number then slug, or every
/// problem found. A missing directory has no fragments.
fn load(root: &Path) -> Result<Vec<(PathBuf, Fragment)>, Vec<String>> {
    let dir = root.join(DIR);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(vec![format!("cannot read {DIR}: {error}")]),
    };
    let mut fragments = Vec::new();
    let mut errors = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                errors.push(format!("cannot read {DIR}: {error}"));
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == README {
            continue;
        }
        let shown = format!("{DIR}/{name}");
        if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            errors.push(format!("{shown}: only fragment files belong here"));
            continue;
        }
        let parsed = parse_name(&name).and_then(|(issue, slug)| {
            let text = fs::read_to_string(entry.path())
                .map_err(|error| format!("cannot read it as UTF-8 text: {error}"))?;
            let sections = parse_body(&text)?;
            Ok(Fragment {
                issue,
                slug,
                sections,
            })
        });
        match parsed {
            Ok(fragment) => fragments.push((entry.path(), fragment)),
            Err(error) => errors.push(format!("{shown}: {error}")),
        }
    }
    if !errors.is_empty() {
        errors.sort();
        return Err(errors);
    }
    fragments.sort_by(|(_, a), (_, b)| (a.issue, &a.slug).cmp(&(b.issue, &b.slug)));
    Ok(fragments)
}

/// `<issue>-<slug>.md`: an issue number without leading zeros, and a slug of
/// lowercase letters and digits in `-`-separated words.
fn parse_name(name: &str) -> Result<(u64, String), String> {
    let wrong =
        || format!("the name must be `<issue>-<slug>.md`, such as `35-journal.md`, not `{name}`");
    let stem = name.strip_suffix(".md").ok_or_else(wrong)?;
    let (issue, slug) = stem.split_once('-').ok_or_else(wrong)?;
    let issue_ok = issue.starts_with(|c: char| ('1'..='9').contains(&c))
        && issue.chars().all(|c| c.is_ascii_digit());
    let slug_ok = slug.split('-').all(|word| {
        !word.is_empty()
            && word
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    });
    if !(issue_ok && slug_ok) {
        return Err(wrong());
    }
    let issue = issue.parse().map_err(|_| wrong())?;
    Ok((issue, slug.to_owned()))
}

/// The sections of a fragment: `### <kind>` headings from [`KINDS`], each used
/// once and followed by at least one `- ` entry. An entry continues on lines
/// indented by two spaces; blank lines separate.
fn parse_body(text: &str) -> Result<Vec<(usize, Vec<String>)>, String> {
    let expected = format!(
        "expected `### <{}>`, a `- ` entry, an entry's continuation indented by two \
         spaces, or a blank line",
        KINDS.join("|")
    );
    // `lines()` would hide a CRLF ending, and `--release` would copy the `\r`
    // into CHANGELOG.md next to LF lines.
    if let Some(index) = text.split('\n').position(|line| line.contains('\r')) {
        return Err(format!(
            "line {}: a carriage return (CRLF line ending); use LF",
            index + 1
        ));
    }
    let mut sections: Vec<(usize, Vec<String>)> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.is_empty() {
            continue;
        }
        if line.trim_end() != line {
            return Err(format!("line {number}: trailing whitespace"));
        }
        if let Some(kind) = line.strip_prefix("### ") {
            let Some(kind) = KINDS.iter().position(|known| *known == kind) else {
                return Err(format!(
                    "line {number}: `### {kind}` is not a section; use one of {}",
                    KINDS.join(", ")
                ));
            };
            if sections.iter().any(|(seen, _)| *seen == kind) {
                return Err(format!(
                    "line {number}: a second `### {}` section",
                    KINDS[kind]
                ));
            }
            empty_section(&sections)?;
            sections.push((kind, Vec::new()));
        } else if line.starts_with("- ") {
            let Some((_, entries)) = sections.last_mut() else {
                return Err(format!(
                    "line {number}: an entry before any `### <section>`"
                ));
            };
            entries.push(line.to_owned());
        } else if line.starts_with("  ") && !line.trim().is_empty() {
            let Some(last) = sections
                .last_mut()
                .and_then(|(_, entries)| entries.last_mut())
            else {
                return Err(format!(
                    "line {number}: an indented line that continues no entry"
                ));
            };
            last.push('\n');
            last.push_str(line);
        } else {
            return Err(format!("line {number}: {expected}"));
        }
    }
    if sections.is_empty() {
        return Err(format!(
            "no section: start with `### <{}>`",
            KINDS.join("|")
        ));
    }
    empty_section(&sections)?;
    Ok(sections)
}

/// An error when the last section so far has no entries.
fn empty_section(sections: &[(usize, Vec<String>)]) -> Result<(), String> {
    match sections.last() {
        Some((kind, entries)) if entries.is_empty() => {
            Err(format!("`### {}` has no entries", KINDS[*kind]))
        }
        _ => Ok(()),
    }
}

/// The `CHANGELOG.md` section for `version`: each kind once, in [`KINDS`]
/// order, with the entries of every fragment in fragment order.
fn assemble<'f>(
    version: &str,
    date: &str,
    fragments: impl Iterator<Item = &'f Fragment>,
) -> String {
    let mut by_kind: Vec<Vec<&str>> = vec![Vec::new(); KINDS.len()];
    for fragment in fragments {
        for (kind, entries) in &fragment.sections {
            by_kind[*kind].extend(entries.iter().map(String::as_str));
        }
    }
    let mut section = format!("## [{version}] - {date}\n");
    for (kind, entries) in by_kind.iter().enumerate() {
        if entries.is_empty() {
            continue;
        }
        section.push_str(&format!("\n### {}\n\n", KINDS[kind]));
        for entry in entries {
            section.push_str(entry);
            section.push('\n');
        }
    }
    section
}

/// `changelog` with `section` placed before the newest release section (the
/// first `## ` line), or at the end when there is none yet.
fn insert(changelog: &str, version: &str, section: &str) -> Result<String, String> {
    if changelog
        .lines()
        .any(|line| line.starts_with(&format!("## [{version}]")))
    {
        return Err(format!(
            "{CHANGELOG} already has a {version} section; bump the version first"
        ));
    }
    let mut offset = 0;
    for line in changelog.split_inclusive('\n') {
        if line.starts_with("## ") {
            return Ok(format!(
                "{}{section}\n{}",
                &changelog[..offset],
                &changelog[offset..]
            ));
        }
        offset += line.len();
    }
    let separator = if changelog.ends_with("\n\n") {
        ""
    } else if changelog.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    };
    Ok(format!("{changelog}{separator}{section}"))
}

/// One changed path: its `git diff --name-status` letter and path.
type Change = (char, String);

/// The paths changed between the merge base of `base` and `HEAD`, and `HEAD`.
fn changed_since(root: &Path, base: &str) -> Result<Vec<Change>, String> {
    if base.is_empty() || base.starts_with('-') {
        return Err(format!("`{base}` is not a revision"));
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["diff", "--name-status", "--no-renames", "-z"])
        .arg(format!("{base}...HEAD"))
        .arg("--")
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git diff against {base} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    parse_name_status(&output.stdout)
}

/// `git diff --name-status --no-renames -z` output: `<letter>\0<path>\0` pairs.
fn parse_name_status(output: &[u8]) -> Result<Vec<Change>, String> {
    let mut fields = output
        .split(|&byte| byte == 0)
        .filter(|field| !field.is_empty());
    let mut changes = Vec::new();
    while let Some(status) = fields.next() {
        let path = fields
            .next()
            .ok_or("git diff output ends without a path".to_owned())?;
        let letter = status
            .first()
            .map(|&byte| char::from(byte))
            .ok_or("git diff output has an empty status".to_owned())?;
        changes.push((letter, String::from_utf8_lossy(path).into_owned()));
    }
    Ok(changes)
}

/// Whether the change touches what a crate ships: any path under
/// `crates/` but a crate's `tests/` (integration tests, fixtures and
/// snapshots), which needs no fragment (#193).
fn touches_crates(changed: &[Change]) -> bool {
    changed.iter().any(|(_, path)| {
        let mut parts = path.split('/');
        parts.next() == Some("crates")
            && !matches!(
                (parts.next(), parts.next(), parts.next()),
                (Some(_), Some("tests"), Some(_))
            )
    })
}

/// Whether a fragment was added or edited (deleting one does not count).
fn adds_fragment(changed: &[Change]) -> bool {
    changed.iter().any(|(status, path)| {
        matches!(status, 'A' | 'M')
            && path
                .strip_prefix(&format!("{DIR}/"))
                .is_some_and(|name| name != README && !name.contains('/') && name.ends_with(".md"))
    })
}

/// `YYYY-MM-DD` with a month 01 to 12 and a day 01 to 31.
fn is_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    let [year, month, day] = parts.as_slice() else {
        return false;
    };
    let number = |part: &str, len: usize| {
        (part.len() == len && part.chars().all(|c| c.is_ascii_digit()))
            .then(|| part.parse::<u32>().ok())
            .flatten()
    };
    number(year, 4).is_some()
        && number(month, 2).is_some_and(|m| (1..=12).contains(&m))
        && number(day, 2).is_some_and(|d| (1..=31).contains(&d))
}

/// Today's date in UTC, as YYYY-MM-DD.
pub(crate) fn today_utc() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The proleptic Gregorian date `days` after 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment(issue: u64, slug: &str, body: &str) -> Fragment {
        Fragment {
            issue,
            slug: slug.to_owned(),
            sections: parse_body(body).expect("a valid fragment"),
        }
    }

    #[test]
    fn names_are_issue_and_slug() {
        assert_eq!(parse_name("35-journal.md"), Ok((35, "journal".to_owned())));
        assert_eq!(
            parse_name("7-bench-harness-v2.md"),
            Ok((7, "bench-harness-v2".to_owned()))
        );
        for bad in [
            "35.md",
            "035-journal.md",
            "0-journal.md",
            "35-.md",
            "35-Journal.md",
            "35-journal--x.md",
            "35-journal-.md",
            "35_journal.md",
            "35-journal.txt",
            "journal.md",
            "35-jour nal.md",
        ] {
            assert!(parse_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_fragment_has_sections_with_entries() {
        let body = "### Added\n\n- One.\n- Two, which\n  continues.\n\n### Security\n\n- Three.\n";
        assert_eq!(
            parse_body(body),
            Ok(vec![
                (
                    0,
                    vec!["- One.".to_owned(), "- Two, which\n  continues.".to_owned()]
                ),
                (3, vec!["- Three.".to_owned()]),
            ])
        );
    }

    #[test]
    fn malformed_fragments_are_refused_with_the_line() {
        let cases = [
            ("", "no section"),
            ("- An entry.\n", "line 1: an entry before any"),
            ("### Added\n", "`### Added` has no entries"),
            ("### Added\n### Fixed\n- x\n", "`### Added` has no entries"),
            (
                "### Removed\n- x\n",
                "line 1: `### Removed` is not a section",
            ),
            (
                "### Added\n- x\n### Added\n- y\n",
                "line 3: a second `### Added`",
            ),
            ("### Added\n- \n", "line 2: trailing whitespace"),
            ("### Added\n-\n", "line 2: expected"),
            ("### Added\n- x \n", "line 2: trailing whitespace"),
            (
                "### Added\n  x\n",
                "line 2: an indented line that continues no entry",
            ),
            ("### Added\nplain text\n", "line 2: expected"),
            ("## Added\n- x\n", "line 1: expected"),
            ("# Title\n### Added\n- x\n", "line 1: expected"),
            ("### Added\r\n- x\r\n", "line 1: a carriage return"),
            ("### Added\n- x\r\n", "line 2: a carriage return"),
            ("### Added\n- x\ry\n", "line 2: a carriage return"),
        ];
        for (body, message) in cases {
            let error = parse_body(body).expect_err(body);
            assert!(error.contains(message), "{body:?}: {error}");
        }
    }

    #[test]
    fn a_release_section_groups_entries_by_kind_in_a_fixed_order() {
        let fragments = [
            fragment(
                5,
                "check",
                "### Fixed\n\n- Fix five.\n\n### Added\n\n- Add five.\n",
            ),
            fragment(
                31,
                "policy",
                "### Added\n\n- Add thirty-one,\n  on two lines.\n",
            ),
        ];
        let section = assemble("0.0.2", "2026-11-15", fragments.iter());
        assert_eq!(
            section,
            "## [0.0.2] - 2026-11-15\n\n### Added\n\n- Add five.\n- Add thirty-one,\n  on two lines.\n\n### Fixed\n\n- Fix five.\n"
        );
    }

    #[test]
    fn the_section_goes_before_the_newest_release() {
        let intro = "# Changelog\n\nIntro.\n\n";
        let old = "## [0.0.1] - 2026-11-01\n\n### Added\n\n- Old.\n";
        let section = "## [0.0.2] - 2026-11-15\n\n### Added\n\n- New.\n";

        let first = insert(intro, "0.0.2", section).expect("insert");
        assert_eq!(first, format!("{intro}{section}"));

        let second = insert(&format!("{intro}{old}"), "0.0.2", section).expect("insert");
        assert_eq!(second, format!("{intro}{section}\n{old}"));

        let twice = insert(&format!("{intro}{section}"), "0.0.2", section);
        assert!(twice.expect_err("a second 0.0.2").contains("already has"));
    }

    #[test]
    fn a_change_to_crates_needs_a_fragment() {
        let change = |status: char, path: &str| (status, path.to_owned());
        let code = [change('M', "crates/callgate/src/lib.rs")];
        assert!(touches_crates(&code));
        assert!(!adds_fragment(&code));

        for fragment in [
            change('A', "changelog.d/35-journal.md"),
            change('M', "changelog.d/35-journal.md"),
        ] {
            assert!(adds_fragment(&[code[0].clone(), fragment]));
        }
        for not_a_fragment in [
            change('D', "changelog.d/35-journal.md"),
            change('M', "changelog.d/README.md"),
            change('A', "changelog.d/sub/35-journal.md"),
            change('A', "CHANGELOG.md"),
        ] {
            assert!(
                !adds_fragment(std::slice::from_ref(&not_a_fragment)),
                "{not_a_fragment:?}"
            );
        }
        assert!(!touches_crates(&[
            change('M', "docs/roadmap.md"),
            change('M', "xtask/src/main.rs")
        ]));
    }

    /// The ruling on #193: a change confined to a crate's `tests/` (its
    /// integration tests, fixtures and snapshots) changes nothing a user
    /// gets, so it needs no fragment. Anything else under `crates/` still
    /// does, alone or beside tests.
    #[test]
    fn a_change_confined_to_tests_needs_no_fragment() {
        let change = |status: char, path: &str| (status, path.to_owned());
        assert!(!touches_crates(&[
            change('M', "crates/callgate-cli/tests/it/message_bound.rs"),
            change(
                'A',
                "crates/callgate-cli/tests/fixtures/check/valid/new.toml"
            ),
            change('D', "crates/callgate/tests/it/old.rs"),
            change('M', "docs/roadmap.md"),
        ]));
        for counts in [
            "crates/callgate/src/lib.rs",
            "crates/callgate/src/tests/mod.rs",
            "crates/callgate/Cargo.toml",
            "crates/callgate/tests.rs",
            "crates/tests/lib.rs",
        ] {
            assert!(touches_crates(&[change('M', counts)]), "{counts}");
            assert!(
                touches_crates(&[
                    change('M', "crates/callgate-cli/tests/it/check.rs"),
                    change('M', counts),
                ]),
                "{counts} beside a test"
            );
        }
    }

    #[test]
    fn name_status_output_is_split_into_changes() {
        let output = b"M\0crates/a b.rs\0A\0changelog.d/35-journal.md\0";
        assert_eq!(
            parse_name_status(output),
            Ok(vec![
                ('M', "crates/a b.rs".to_owned()),
                ('A', "changelog.d/35-journal.md".to_owned()),
            ])
        );
        assert!(parse_name_status(b"M\0").is_err());
    }

    #[test]
    fn dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_757), (2026, 10, 31));
        assert_eq!(civil_from_days(20_758), (2026, 11, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert!(is_date("2026-11-01"));
        for bad in [
            "2026-13-01",
            "2026-11-32",
            "2026-1-01",
            "26-11-01",
            "2026/11/01",
            "",
        ] {
            assert!(!is_date(bad), "{bad}");
        }
    }

    #[test]
    fn release_moves_fragments_into_the_changelog() {
        let root = std::env::temp_dir().join(format!("xtask-changelog-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(DIR)).expect("mkdir");
        fs::write(root.join(CHANGELOG), "# Changelog\n\nIntro.\n").expect("write");
        fs::write(root.join(DIR).join(README), "How to write a fragment.\n").expect("write");
        fs::write(
            root.join(DIR).join("31-policy.md"),
            "### Added\n\n- Policy.\n",
        )
        .expect("write");
        fs::write(root.join(DIR).join("5-check.md"), "### Added\n\n- Check.\n").expect("write");

        assert_eq!(release(&root, Some("2026-11-15")), ExitCode::SUCCESS);

        let text = fs::read_to_string(root.join(CHANGELOG)).expect("read");
        assert_eq!(
            text,
            format!(
                "# Changelog\n\nIntro.\n\n## [{VERSION}] - 2026-11-15\n\n### Added\n\n- Check.\n- Policy.\n"
            )
        );
        let left: Vec<_> = fs::read_dir(root.join(DIR))
            .expect("read dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(
            left,
            [README],
            "the fragments are deleted, the README stays"
        );
        assert_eq!(
            release(&root, Some("2026-11-15")),
            ExitCode::FAILURE,
            "nothing left to release"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_repository_fragments_are_valid() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        if let Err(errors) = load(root) {
            panic!("{}", errors.join("\n"));
        }
    }
}
