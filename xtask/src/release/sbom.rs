//! `release sboms`: a CycloneDX file for each binary and target (section 4 of
//! 8214110399 on #538).
//!
//! cargo-cyclonedx takes the features of the whole workspace, so it lists
//! crates that no binary of ours holds. Each file is cut to what `cargo tree`
//! resolves for the release's build, and a crate of that tree which the tool
//! did not list is a failure.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde_json::Value;

use super::{Answer, Version, run_in};
use crate::package::{BINARIES, NPM_PLATFORMS};

const SCHEMA_WORKER: &str = "callgate-schema-worker";

/// The package a shipped binary is built from: the schema worker has its own,
/// and `callgate`, `callgate-worker` and `callgate-typecheck` share one.
fn package_of(binary: &str) -> &'static str {
    match binary {
        SCHEMA_WORKER => "callgate-schema",
        _ => "callgate-cli",
    }
}

/// The name of the SBOM of `binary` for a Rust `target`.
pub fn sbom_name(binary: &str, version: &str, target: &str) -> String {
    format!("{binary}-{version}-{target}.cdx.json")
}

/// Writes every SBOM into `out`, or none. The tool writes beside each
/// manifest, so it works on a copy of the commit at `root`.
pub fn run(root: &Path, version: &str, out: &Path) -> Answer {
    let version = Version::parse(version)?.text;
    let copy = tempfile::tempdir().map_err(|error| format!("no directory: {error}"))?;
    let place = copy
        .path()
        .canonicalize()
        .map_err(|error| format!("no directory: {error}"))?;
    let archive = place.join("tree.tar");
    let text = |path: &Path| path.display().to_string();
    super::git(root, &["archive", "--output", &text(&archive), "HEAD"])?;
    run_in(&place, "tar", &["-xf", &text(&archive)])?;

    let mut made = Vec::new();
    for platform in NPM_PLATFORMS {
        let target = platform.target;
        run_in(
            &place,
            "cargo-cyclonedx",
            &[
                "cyclonedx",
                "--no-build-deps",
                "--format",
                "json",
                "--describe",
                "binaries",
                "--spec-version",
                "1.5",
                "--target",
                target,
            ],
        )?;
        let trees = trees(&place, target)?;
        for binary in BINARIES {
            let package = package_of(binary);
            let from = format!("crates/{package}/{binary}_bin.cdx.json");
            let name = sbom_name(binary, &version, target);
            let sbom = fs::read_to_string(place.join(&from))
                .map_err(|error| format!("cannot read {from}: {error}"))?
                // Where the copy was says nothing to a reader.
                .replace(&format!("file://{}/", text(&place)), "file:///");
            let sbom = cut(&sbom, &trees[package]).map_err(|why| format!("{name}: {why}"))?;
            made.push((name, sbom));
        }
    }
    fs::create_dir_all(out).map_err(|error| format!("cannot write the SBOMs: {error}"))?;
    for (name, sbom) in made {
        fs::write(out.join(&name), sbom)
            .map_err(|error| format!("cannot write {name}: {error}"))?;
    }
    Ok(String::new())
}

/// The crates of each package's binaries, as `<name> <version>`, with the
/// features the release's build gives them: it builds both packages at once.
fn trees(root: &Path, target: &str) -> Result<BTreeMap<&'static str, BTreeSet<String>>, String> {
    let packages: BTreeSet<&'static str> = BINARIES.iter().map(|name| package_of(name)).collect();
    let mut args = vec!["tree", "--locked", "-e", "normal", "--target", target];
    args.extend(["--prefix", "depth", "--format", " {p}"]);
    for package in &packages {
        args.extend(["-p", package]);
    }
    let printed = run_in(root, env!("CARGO"), &args)?;
    // `<depth> <name> v<version> …`; a crate's own crates are printed the first
    // time only.
    let mut below: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut path: Vec<String> = Vec::new();
    for line in printed.lines().filter(|line| !line.trim().is_empty()) {
        let mut words = line.split(' ');
        let depth = words.next().and_then(|depth| depth.parse::<usize>().ok());
        let (Some(depth), Some(name), Some(version)) = (depth, words.next(), words.next()) else {
            return Err(format!("cargo tree said {line:?}"));
        };
        if depth > path.len() {
            return Err(format!("cargo tree said {line:?} out of order"));
        }
        let one = format!("{name} {}", version.trim_start_matches('v'));
        path.truncate(depth);
        if let Some(parent) = path.last() {
            below.entry(parent.clone()).or_default().insert(one.clone());
        }
        path.push(one);
    }
    let version = env!("CARGO_PKG_VERSION");
    let mut trees = BTreeMap::new();
    for package in packages {
        let own = format!("{package} {version}");
        let mut found = BTreeSet::new();
        let mut left = vec![own.clone()];
        while let Some(one) = left.pop() {
            for next in below.get(&one).into_iter().flatten() {
                if found.insert(next.clone()) {
                    left.push(next.clone());
                }
            }
        }
        if found.is_empty() {
            return Err(format!("cargo tree resolves nothing for {own}"));
        }
        trees.insert(package, found);
    }
    Ok(trees)
}

/// The SBOM with the crates of `tree` only, which must all be in it.
fn cut(sbom: &str, tree: &BTreeSet<String>) -> Result<String, String> {
    let mut sbom: Value =
        serde_json::from_str(sbom).map_err(|error| format!("it does not parse: {error}"))?;
    let of = |one: &Value, name: &str| one[name].as_str().unwrap_or_default().to_owned();
    let mut listed = BTreeSet::new();
    let mut refs = BTreeSet::from([of(&sbom["metadata"]["component"], "bom-ref")]);
    let components = sbom["components"]
        .as_array_mut()
        .ok_or("it has no components")?;
    components.retain(|one| {
        let name = format!("{} {}", of(one, "name"), of(one, "version"));
        let kept = tree.contains(&name);
        if kept {
            refs.insert(of(one, "bom-ref"));
            listed.insert(name);
        }
        kept
    });
    if let Some(lacks) = tree.difference(&listed).next() {
        return Err(format!("it does not list {lacks}, which the binary holds"));
    }
    let edges = sbom["dependencies"]
        .as_array_mut()
        .ok_or("it has no dependencies")?;
    let known = |one: &Value| one.as_str().is_some_and(|one| refs.contains(one));
    edges.retain(|edge| known(&edge["ref"]));
    for edge in edges {
        if let Some(on) = edge["dependsOn"].as_array_mut() {
            on.retain(known);
        }
    }
    Ok(format!("{sbom:#}\n"))
}
