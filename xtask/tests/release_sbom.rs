//! TRU-004 (#538), section 4 of the ruling 8214110399: one SBOM for each
//! binary and target, and each lists what `cargo tree` resolves for it.
//!
//! cargo-cyclonedx is not installed where these rows run. A stand-in writes
//! what it writes, one file for each binary of the workspace, and lists all of
//! `Cargo.lock` in each: the real one takes the features of the whole
//! workspace, and so names crates that no binary of ours holds.

#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const TARGETS: [&str; 4] = [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-musl",
    "x86_64-unknown-linux-musl",
];
const BINARIES: [(&str, &str); 4] = [
    ("callgate", "callgate-cli"),
    ("callgate-worker", "callgate-cli"),
    ("callgate-typecheck", "callgate-cli"),
    ("callgate-schema-worker", "callgate-schema"),
];

/// `LEFT_OUT` is a crate the stand-in does not list.
const TOOL: &str = r##"#!/usr/bin/env python3
import json, os, re, sys
args = sys.argv[1:]
want = {"--format": "json", "--describe": "binaries", "--spec-version": "1.5"}
assert args[0] == "cyclonedx" and "--no-build-deps" in args, args
assert all(args[args.index(k) + 1] == v for k, v in want.items()), args
target = args[args.index("--target") + 1]
root = os.getcwd()
crates = re.findall(r'\[\[package\]\]\nname = "(.+)"\nversion = "(.+)"\n(source)?', open("Cargo.lock").read())
def ref(name, version, source):
    return f"registry+x#{name}@{version}" if source else f"path+file://{root}/crates/{name}#{version}"
crates = [c for c in crates if c[0] != os.environ.get("LEFT_OUT")]
for crate, names in {"callgate-cli": ["callgate", "callgate-worker", "callgate-typecheck"],
                     "callgate-schema": ["callgate-schema-worker"], "callgate-testkit": ["fake-worker"]}.items():
    for name in names:
        version = next(v for n, v, s in crates if n == crate)
        held = [{"bom-ref": ref(*c), "name": c[0], "version": c[1]} for c in crates if c[0] != crate]
        body = {"bomFormat": "CycloneDX", "specVersion": "1.5",
                "metadata": {"component": {"bom-ref": ref(crate, version, ""), "name": name, "version": version},
                             "properties": [{"name": "cdx:rustc:sbom:target:triple", "value": target}]},
                "components": held,
                "dependencies": [{"ref": ref(*c), "dependsOn": [ref(*d) for d in crates]} for c in crates]}
        json.dump(body, open(f"crates/{crate}/{name}_bin.cdx.json", "w"))
"##;

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace")
        .to_path_buf()
}

fn sboms(dir: &Path, left_out: &str) -> Output {
    let commands = dir.join("commands");
    fs::create_dir_all(&commands).expect("create");
    let tool = commands.join("cargo-cyclonedx");
    fs::write(&tool, TOOL).expect("write");
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).expect("chmod");
    let path = std::env::var("PATH").expect("PATH");
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["release", "sboms", "--version", VERSION, "--out"])
        .arg(dir.join("out"))
        .current_dir(repository())
        .env("PATH", format!("{}:{path}", commands.display()))
        .env("LEFT_OUT", left_out)
        .output()
        .expect("run xtask")
}

/// What the release's archives are built from: both packages in one `cargo
/// build`, whose features are the two packages' together.
const TOGETHER: [&str; 2] = ["callgate-cli", "callgate-schema"];

/// The crates of the binaries of each package, itself left out, when one `cargo
/// build` makes `packages`. Cargo writes the whole tree of each here, with
/// nothing left out as said before.
fn resolved(packages: &[&str], target: &str) -> BTreeMap<String, BTreeSet<String>> {
    let output = Command::new(env!("CARGO"))
        .args(["tree", "--locked", "--no-dedupe", "--target", target])
        .args(packages.iter().flat_map(|name| ["-p", name]))
        .args(["-e", "normal", "--prefix", "depth", "--format", " {p}"])
        .current_dir(repository())
        .output()
        .expect("run cargo");
    assert!(output.status.success(), "{output:?}");
    let mut own = String::new();
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in String::from_utf8(output.stdout).expect("text").lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words[..] {
            ["0", name, ..] => name.clone_into(&mut own),
            [_, name, version, ..] => {
                let one = format!("{name} {}", version.trim_start_matches('v'));
                found.entry(own.clone()).or_default().insert(one);
            }
            // Between the two trees.
            [""] => {}
            _ => panic!("cargo tree said {line:?}"),
        }
    }
    assert_eq!(found.len(), packages.len(), "{:?}", found.keys());
    found
}

/// The ruling 8215744090 on finding 1: the SBOMs are of the archives, and a
/// wheel's binaries are built apart: `callgate-schema` alone, and on Linux for
/// glibc. No crate of them is missing from the SBOM of the same system.
#[test]
fn tru_004_an_sbom_leaves_out_no_crate_of_a_wheels_binary() {
    // As the build's wheel job does it.
    let read = |name: &str| fs::read_to_string(repository().join(name)).expect("read");
    let workflow = read(".github/workflows/prerelease-build.yml");
    assert!(workflow.contains("manylinux: auto"));
    assert!(workflow.contains("--out dist -m crates/callgate-cli/Cargo.toml\n"));
    let script = read(".github/scripts/stage-schema-worker.sh");
    assert!(script.contains("args=(build --release --locked -p callgate-schema --bin "));
    std::thread::scope(|scope| {
        for target in TARGETS {
            scope.spawn(move || {
                let listed = resolved(&TOGETHER, target);
                let wheels = target.replace("-musl", "-gnu");
                for package in TOGETHER {
                    let held = &resolved(&[package], &wheels)[package];
                    assert!(held.len() > 100, "{package} for {wheels}: {held:?}");
                    let lacks: Vec<_> = held.difference(&listed[package]).collect();
                    assert!(lacks.is_empty(), "{package} for {wheels}: {lacks:?}");
                }
            });
        }
    });
}

/// The build that the SBOMs describe is that one.
#[test]
fn tru_004_the_release_builds_both_packages_at_once() {
    let workflow = repository().join(".github/workflows/prerelease-build.yml");
    let text = fs::read_to_string(workflow).expect("read");
    let build = "cargo build --release --locked -p callgate-cli -p callgate-schema --target";
    assert_eq!(text.matches(build).count(), 1);
}

#[test]
fn tru_004_each_binary_and_target_has_an_sbom_of_what_is_in_it() {
    let dir = tempfile::tempdir().expect("a directory");
    let output = sboms(dir.path(), "");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    let mut names = BTreeSet::new();
    for target in TARGETS {
        let resolved = resolved(&TOGETHER, target);
        for (binary, package) in BINARIES {
            let name = format!("{binary}-{VERSION}-{target}.cdx.json");
            let text = fs::read_to_string(dir.path().join("out").join(&name)).expect(&name);
            // Where it was made says nothing to a reader.
            assert_eq!(
                text.matches("path+file://").count(),
                text.matches("path+file:///crates/").count(),
                "{name}"
            );
            let sbom: Value = serde_json::from_str(&text).expect("JSON");
            assert_eq!(sbom["metadata"]["component"]["name"], binary);
            assert_eq!(sbom["metadata"]["properties"][0]["value"], target);
            let text = |value: &Value| value.as_str().expect("text").to_owned();
            let all = sbom["components"].as_array().expect("components");
            let listed: BTreeSet<String> = all
                .iter()
                .map(|one| format!("{} {}", text(&one["name"]), text(&one["version"])))
                .collect();
            assert_eq!(listed, resolved[package], "{name}");
            // Nothing points at what is not listed.
            let mut refs: BTreeSet<String> = all.iter().map(|one| text(&one["bom-ref"])).collect();
            refs.insert(text(&sbom["metadata"]["component"]["bom-ref"]));
            let edges = sbom["dependencies"].as_array().expect("dependencies");
            assert_eq!(edges.len(), refs.len(), "{name}");
            for edge in edges {
                assert!(refs.contains(&text(&edge["ref"])), "{name}");
                for on in edge["dependsOn"].as_array().expect("a list") {
                    assert!(refs.contains(&text(on)), "{name}: {on}");
                }
            }
            names.insert(name);
        }
    }
    let written: BTreeSet<String> = fs::read_dir(dir.path().join("out"))
        .expect("read")
        .map(|entry| entry.expect("an entry").file_name().display().to_string())
        .collect();
    assert_eq!(written, names);
    // Its own files are not left in the tree.
    let left = repository().join("crates/callgate-testkit/fake-worker_bin.cdx.json");
    assert!(!left.exists());
}

/// A list that lacks a crate is worse than none.
#[test]
fn tru_004_an_sbom_that_lacks_a_crate_is_not_made() {
    let dir = tempfile::tempdir().expect("a directory");
    let output = sboms(dir.path(), "serde_json");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("serde_json"), "{said}");
    let left = fs::read_dir(dir.path().join("out")).map_or(0, Iterator::count);
    assert_eq!(left, 0);
}
