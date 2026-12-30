//! TRU-004 (#538), section 4 of the ruling 8214110399: one SBOM for each
//! binary and target, and each lists what `cargo tree` resolves for it.
//!
//! cargo-cyclonedx is not installed where these rows run. A stand-in writes
//! what it writes, one file for each binary of the workspace, and lists all of
//! `Cargo.lock` in each: the real one takes the features of the whole
//! workspace, and so names crates that no binary of ours holds.

#![cfg(unix)]

use std::collections::BTreeSet;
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

/// The crates `cargo tree` resolves for a package's binaries, itself left out.
fn resolved(package: &str, target: &str) -> BTreeSet<String> {
    let output = Command::new(env!("CARGO"))
        .args(["tree", "--locked", "-p", package, "--target", target])
        .args(["-e", "normal", "--prefix", "none", "--format", "{p}"])
        .current_dir(repository())
        .output()
        .expect("run cargo");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .expect("text")
        .lines()
        .map(|line| {
            let mut words = line.split(' ');
            let (name, version) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
            format!("{name} {}", version.trim_start_matches('v'))
        })
        .filter(|name| *name != format!("{package} {VERSION}"))
        .collect()
}

#[test]
fn tru_004_each_binary_and_target_has_an_sbom_of_what_is_in_it() {
    let dir = tempfile::tempdir().expect("a directory");
    let output = sboms(dir.path(), "");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    let mut names = BTreeSet::new();
    for target in TARGETS {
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
            assert_eq!(listed, resolved(package, target), "{name}");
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
