//! TRU-004 (#538): `cargo xtask release prepare <version>`, by section 1 of
//! 8214069225 and of the ruling 8214110399. It changes the tree and nothing
//! else: the release's pull request is made by hand.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// What holds the workspace's version, and so what a prepare changes.
const PLACES: [&str; 8] = [
    "Cargo.lock",
    "Cargo.toml",
    "conformance/adapters/callgate/adapter.toml",
    "crates/callgate-cli/README.md",
    "crates/callgate/README.md",
    "fuzz/Cargo.lock",
    "packaging/npm/callgate/README.md",
    "packaging/npm/callgate/package.json",
];

/// Where the old version may stay, by the start of a path, and why. A place on
/// neither list fails the row (8214110399, section 1).
const STAYS: [(&str, &str); 13] = [
    ("CHANGELOG.md", "its earlier sections"),
    ("changelog.d/", "says what an earlier version did"),
    ("docs/", "records and examples; release.md's 0.0.1 section"),
    (".github/workflows/prerelease-build.yml", "a comment on #6"),
    ("THIRD-PARTY-NOTICES", "other crates at that number"),
    ("deny.toml", "other crates at that number"),
    ("bench/", "recorded rounds, and other projects' lock files"),
    (
        "conformance/",
        "the suite's own version, fixtures and lock files",
    ),
    ("fuzz/seeds/", "seeds"),
    ("fuzz/fuzz_targets/", "values a target reads"),
    ("scripts/", "fixtures of the scripts' tests"),
    ("site/", "other projects at that number"),
    ("xtask/", "fixtures"),
];

/// A crate's code and tests hold versions as values, and its manifest other
/// crates'. What else a crate has, a README first, is searched.
fn stays(name: &str) -> bool {
    let code = ["/src/", "/tests/", "/benches/", "/Cargo.toml"];
    STAYS.iter().any(|(start, _)| name.starts_with(start))
        || (name.starts_with("crates/") && code.iter().any(|part| name.contains(part)))
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace")
        .to_path_buf()
}

fn git(at: &Path, args: &[&str]) -> Vec<u8> {
    let output = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(["-c", "commit.gpgsign=false", "-c", "core.quotePath=false"])
        .args(args)
        .current_dir(at)
        .output()
        .expect("run git");
    assert!(output.status.success(), "git {args:?}: {output:?}");
    output.stdout
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// A repository with this one's places, changelog and two fragments.
struct Tree(tempfile::TempDir);

impl Tree {
    fn new() -> Self {
        let tree = Self(tempfile::tempdir().expect("a directory"));
        for place in PLACES
            .iter()
            .chain(&["CHANGELOG.md", "changelog.d/README.md"])
        {
            tree.write(place, &read(&repository().join(place)));
        }
        tree.write("changelog.d/1-one.md", "### Added\n\n- One thing.\n");
        tree.write("changelog.d/2-two.md", "### Fixed\n\n- Another thing.\n");
        git(tree.path(), &["init", "-q", "-b", "main"]);
        git(tree.path(), &["add", "."]);
        git(tree.path(), &["commit", "-q", "-m", "c"]);
        tree
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.path().join(name);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create");
        fs::write(path, text).expect("write");
    }

    fn prepare(&self, version: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["release", "prepare", version, "--root"])
            .arg(self.path())
            .args(["--date", "2027-02-03"])
            .output()
            .expect("run xtask")
    }

    fn changed(&self) -> BTreeSet<String> {
        String::from_utf8(git(self.path(), &["status", "--porcelain", "-uall"]))
            .expect("text")
            .lines()
            .map(|line| line[3..].to_owned())
            .collect()
    }
}

#[track_caller]
fn succeeds(output: &Output) {
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{said}");
}

/// Whole versions only: `0.0.1` is not in `10.0.1` or `0.0.10`.
fn holds(text: &str, version: &str) -> bool {
    text.match_indices(version).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let mut after = text[at + version.len()..].chars();
        let next = after.next();
        !before.is_some_and(|c| c.is_ascii_digit() || c == '.')
            && !next.is_some_and(|c| c.is_ascii_digit())
            && !(next == Some('.') && after.next().is_some_and(|c| c.is_ascii_digit()))
    })
}

const NEXT: &str = "7.77.0";

#[test]
fn tru_004_prepare_writes_the_version_in_every_place_and_moves_the_changelog() {
    let tree = Tree::new();
    succeeds(&tree.prepare(NEXT));
    let mut expected: BTreeSet<String> = PLACES.map(str::to_owned).into();
    expected.extend(
        [
            "CHANGELOG.md",
            "changelog.d/1-one.md",
            "changelog.d/2-two.md",
        ]
        .map(str::to_owned),
    );
    assert_eq!(tree.changed(), expected);
    for place in PLACES {
        assert!(holds(&read(&tree.path().join(place)), NEXT), "{place}");
    }
    let changelog = read(&tree.path().join("CHANGELOG.md"));
    assert!(
        changelog.contains("## [7.77.0] - 2027-02-03"),
        "{changelog}"
    );
    assert!(changelog.contains("- One thing.") && changelog.contains("- Another thing."));
    assert!(!tree.path().join("changelog.d/1-one.md").exists());
}

/// Every tracked file of this repository, as a prepare leaves it.
#[test]
fn tru_004_no_place_that_holds_the_version_is_forgotten() {
    let tree = Tree::new();
    succeeds(&tree.prepare(NEXT));
    let old = version();
    let tracked = String::from_utf8(git(&repository(), &["ls-files", "-z"])).expect("text");
    let mut left = Vec::new();
    for name in tracked.split_terminator('\0') {
        let place = PLACES.contains(&name);
        if !place && stays(name) {
            continue;
        }
        let from = if place {
            tree.path().to_path_buf()
        } else {
            repository()
        };
        let Ok(bytes) = fs::read(from.join(name)) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        if name.ends_with("Cargo.lock") {
            // Another crate at the same number has a source; ours has none.
            left.extend(
                text.split("\n[[package]]\n")
                    .filter(|entry| !entry.contains("\nsource = "))
                    .filter(|entry| entry.contains(&format!("version = \"{old}\"")))
                    .map(|entry| format!("{name}: {entry}")),
            );
        } else {
            // A dependency of the workspace at the same number stays.
            left.extend(
                text.lines()
                    .filter(|line| holds(line, &old))
                    .filter(|line| name != "Cargo.toml" || line.contains("callgate"))
                    .map(|line| format!("{name}: {line}")),
            );
        }
    }
    assert!(
        left.is_empty(),
        "the version {old} is left in:\n{}",
        left.join("\n")
    );
}

/// Another crate, or another package, at the number the workspace had.
#[test]
fn tru_004_prepare_leaves_what_is_not_ours() {
    let tree = Tree::new();
    let old = version();
    let lock = tree.path().join("Cargo.lock");
    let other = format!(
        "\n[[package]]\nname = \"zz-other\"\nversion = \"{old}\"\nsource = \"registry+https://x\"\n"
    );
    fs::write(&lock, read(&lock) + &other).expect("write");
    let manifest = tree.path().join("Cargo.toml");
    fs::write(
        &manifest,
        read(&manifest) + &format!("\n[x]\nzz-other = \"{old}\"\n"),
    )
    .expect("write");
    git(tree.path(), &["commit", "-q", "-am", "c"]);
    succeeds(&tree.prepare(NEXT));
    assert!(read(&lock).contains(&other), "the lock's other crate");
    assert!(
        read(&manifest).contains(&format!("zz-other = \"{old}\"")),
        "a dependency"
    );
}

#[test]
fn tru_004_prepare_takes_only_a_version_above_the_last() {
    let tree = Tree::new();
    git(tree.path(), &["tag", "v0.5.0"]);
    let old = version();
    for bad in [
        old.as_str(),
        "0.0.0",
        "0.4.9",
        "0.5.0",
        "0.5.0-rc.1",
        "v7.0.0",
        "7.0",
        "7.0.0+b",
        "",
        "7.0.0-x",
    ] {
        let output = tree.prepare(bad);
        assert_eq!(output.status.code(), Some(1), "{bad:?}");
        assert!(tree.changed().is_empty(), "{bad:?} changed the tree");
    }
    succeeds(&tree.prepare("7.0.0-rc.1"));
}

/// All of it or none: a tree it cannot change whole is left as it was.
#[test]
fn tru_004_prepare_changes_nothing_when_it_refuses() {
    let dirty = Tree::new();
    dirty.write("CHANGELOG.md", "mine\n");
    assert_eq!(dirty.prepare(NEXT).status.code(), Some(1));
    assert_eq!(dirty.changed(), BTreeSet::from(["CHANGELOG.md".to_owned()]));

    let old = version();
    for place in PLACES {
        let tree = Tree::new();
        let text = read(&tree.path().join(place));
        tree.write(place, &text.replace(&old, "x.y.z"));
        git(tree.path(), &["commit", "-q", "-am", "c"]);
        let output = tree.prepare(NEXT);
        assert_eq!(output.status.code(), Some(1), "{place} does not hold it");
        assert!(tree.changed().is_empty(), "{place}: a part was changed");
    }

    let empty = Tree::new();
    git(
        empty.path(),
        &["rm", "-q", "changelog.d/1-one.md", "changelog.d/2-two.md"],
    );
    git(empty.path(), &["commit", "-q", "-m", "c"]);
    assert_eq!(
        empty.prepare(NEXT).status.code(),
        Some(1),
        "nothing to release"
    );
    assert!(empty.changed().is_empty());
}
