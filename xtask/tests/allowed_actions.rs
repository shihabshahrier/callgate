//! TRU-004 (#538, 8218460633): GitHub reads a whole workflow before it starts
//! a job, and starts none when one step names an action the repository does not
//! allow. The setting is not in the tree, so the list it must equal is.

use std::fs;
use std::path::{Path, PathBuf};

use saphyr::{LoadableYamlNode, Yaml};

const LIST: &str = ".github/allowed-actions.txt";

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The value of each key `uses`, however it is written, in the file's order;
/// `None` for one that is no text.
fn values(node: &Yaml<'_>, all: &mut Vec<Option<String>>) {
    if let Some(map) = node.as_mapping() {
        for (key, value) in map {
            if key.as_str() == Some("uses") {
                all.push(value.as_str().map(str::to_owned));
            }
            values(value, all);
        }
    } else if let Some(sequence) = node.as_sequence() {
        for one in sequence {
            values(one, all);
        }
    }
}

/// What is wrong between the workflows, `(name, text)`, and the list.
fn problems(files: &[(String, String)], list: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    let mut allowed: Vec<(&str, bool)> = Vec::new();
    for line in list.lines().filter(|line| !line.starts_with('#')) {
        match line.split_once(": ") {
            Some((name, why)) if name.matches('/').count() == 1 && !why.trim().is_empty() => {
                allowed.push((name, false));
            }
            _ => wrong.push(format!("{LIST}: `{line}` is not `owner/name: reason`")),
        }
    }
    for (file, text) in files {
        let mut read = Vec::new();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim_start();
            let line = line.strip_prefix("- ").unwrap_or(line);
            let Some(uses) = line.strip_prefix("uses:") else {
                continue;
            };
            let uses = uses.split(" #").next().unwrap_or_default().trim();
            let at = format!("{file}:{}", number + 1);
            read.push(uses);
            // This repository's own, at the same commit. The files read here
            // are those under `.github`, so its own steps are among them.
            let own = uses.strip_prefix("./").or(uses.strip_prefix("$/"));
            if let Some(path) = own {
                if !path.starts_with(".github/") || path.contains("..") {
                    wrong.push(format!("{at}: `{uses}` is not under .github"));
                }
                continue;
            }
            let pinned = uses.split_once('@').filter(|(_, commit)| {
                commit.len() == 40 && commit.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
            let Some((path, _)) = pinned else {
                wrong.push(format!("{at}: `{uses}` is no action pinned by its commit"));
                continue;
            };
            // `owner/name`, without the directory of an action in it.
            let end = path
                .match_indices('/')
                .nth(1)
                .map_or(path.len(), |(at, _)| at);
            let name = &path[..end];
            if name.starts_with("actions/") {
                continue;
            }
            match allowed.iter_mut().find(|(one, _)| *one == name) {
                Some((_, used)) => *used = true,
                None => wrong.push(format!("{at}: {name} is not in {LIST}")),
            }
        }
        let documents = match Yaml::load_from_str(text) {
            Ok(documents) => documents,
            Err(error) => {
                wrong.push(format!("{file} is not read: {error}"));
                continue;
            }
        };
        let mut there = Vec::new();
        for document in &documents {
            values(document, &mut there);
        }
        if there.contains(&None) {
            wrong.push(format!("{file} has a `uses` that is no text"));
        }
        // Not how many: a line that only looks like a step would make up for
        // a step that is not read.
        let there: Vec<&str> = there.iter().flatten().map(String::as_str).collect();
        if there != read {
            wrong.push(format!(
                "{file}: its `uses` are {there:?}, and its lines give {read:?}"
            ));
        }
    }
    for (name, used) in allowed {
        if !used {
            wrong.push(format!("{LIST}: no workflow uses {name}"));
        }
    }
    wrong
}

fn yaml(dir: &Path, all: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).expect("read") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            yaml(&path, all);
        } else if path
            .extension()
            .is_some_and(|end| end == "yml" || end == "yaml")
        {
            let name = path.strip_prefix(repository()).expect("inside");
            let text = fs::read_to_string(&path).expect("read");
            all.push((name.display().to_string(), text));
        }
    }
}

#[test]
fn tru_004_every_action_is_on_the_list_the_repository_allows() {
    let mut files = Vec::new();
    yaml(&repository().join(".github"), &mut files);
    files.sort();
    for name in ["ci.yml", "release.yml", "prerelease-build.yml"] {
        let path = format!(".github/workflows/{name}");
        assert!(files.iter().any(|(one, _)| *one == path), "{name}");
    }
    let list = fs::read_to_string(repository().join(LIST)).expect("the list");
    let wrong = problems(&files, &list);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn tru_004_an_action_that_is_not_read_or_not_listed_is_named_with_its_line() {
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let list = "# why\nsome/tool: it does a thing\n";
    let says = |step: &str, list: &str| {
        let text =
            format!("jobs:\n  a:\n    steps:\n      - uses: some/tool@{commit} # v1\n{step}\n");
        problems(&[("w.yml".to_owned(), text)], list)
    };
    for fine in [
        String::new(),
        format!("      - uses: actions/checkout@{commit} # v7"),
        format!("      - name: x\n        uses: some/tool/part@{commit}"),
        "      - uses: ./.github/actions/ours".to_owned(),
        "  b:\n    uses: $/.github/workflows/ours.yml".to_owned(),
    ] {
        assert_eq!(says(&fine, list), Vec::<String>::new(), "{fine}");
    }
    let other = format!("w.yml:5: other/tool is not in {LIST}");
    let step = format!("      - uses: other/tool@{commit} # v1");
    assert_eq!(says(&step, list), [other]);
    for (step, why) in [
        (
            format!("      - uses: Some/tool@{commit}"),
            "w.yml:5: Some/tool",
        ),
        (
            format!("      - uses: actionsx/checkout@{commit}"),
            "w.yml:5: actionsx/",
        ),
        (
            "      - uses: some/tool@v1".to_owned(),
            "w.yml:5: `some/tool@v1`",
        ),
        ("      - uses: some/tool".to_owned(), "w.yml:5: `some/tool`"),
        (
            "      - uses: docker://alpine:3".to_owned(),
            "w.yml:5: `docker",
        ),
        (
            "      - uses:\n          some/tool".to_owned(),
            "w.yml:5: ``",
        ),
        (format!("      - {{ uses: other/tool@{commit} }}"), "w.yml"),
        (format!("      - \"uses\": other/tool@{commit}"), "w.yml"),
        (
            "      - { uses: [other/tool] }".to_owned(),
            "w.yml has a `uses` that is no text",
        ),
        ("      - [".to_owned(), "w.yml is not read"),
    ] {
        let wrong = says(&step, list);
        let named = wrong.iter().any(|one| one.starts_with(why));
        assert!(named, "{step}: {wrong:?}");
    }
    // The pin is a whole commit: not a short one, and no branch of that length.
    for pin in ["0123456", &"main".repeat(10)] {
        let step = format!("      - uses: some/tool@{pin}");
        let named = format!("w.yml:5: `some/tool@{pin}` is no action pinned by its commit");
        assert!(says(&step, list).contains(&named), "{pin}");
    }
    // The list itself: a reason for each, and none that nothing uses.
    for (line, why) in [
        ("other/tool: for nothing", "no workflow uses other/tool"),
        ("other/tool", "`other/tool` is not"),
        ("other: a reason", "`other: a reason` is not"),
        ("other/tool:  ", "`other/tool:  ` is not"),
    ] {
        let wrong = says("", &format!("{list}{line}\n"));
        assert_eq!(wrong.len(), 1, "{line}: {wrong:?}");
        assert!(wrong[0].contains(why), "{line}: {wrong:?}");
    }
}

/// Finding 6 of 8218733379: a line that only looks like a step may not make up
/// for a step that is not read. And a file of this repository is read only
/// under `.github`.
#[test]
fn tru_004_a_uses_that_is_not_read_as_it_is_written_is_a_problem() {
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let list = "some/tool: it does a thing\n";
    let first = format!("jobs:\n  a:\n    steps:\n      - uses: some/tool@{commit}\n");
    let passes: Vec<String> = [
        format!(
            "      - run: |\n          uses: some/tool@{commit}\n      - {{ uses: evil/tool@main }}"
        ),
        "      - run: |\n          uses: ./.github/x\n      - \"uses\": evil/tool@main".to_owned(),
        "      - run: |\n          uses: ./x\n      - \"uses\": evil/tool@main".to_owned(),
        format!(
            "      - run: |\n          uses: some/tool@{commit}\n      - {{ uses: [evil/tool] }}"
        ),
        "      - uses: ./x".to_owned(),
        "      - uses: $/x/ours.yml".to_owned(),
        "      - uses: ./.github/../x".to_owned(),
    ]
    .into_iter()
    .filter(|step| problems(&[("w.yml".to_owned(), format!("{first}{step}\n"))], list).is_empty())
    .collect();
    assert!(
        passes.is_empty(),
        "no problem in:\n{}",
        passes.join("\n---\n")
    );
}
