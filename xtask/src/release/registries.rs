//! What each registry holds of a version, as its own public answer says it.
//! An answer that is not understood is an error, never "nothing".

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::{Registry, Version, hex, python_version, run_in};
use crate::package::{NPM_PLATFORMS, NpmPlatform};

/// Each file a registry holds and its digest, as [`Registry::digest`] writes
/// one. What cannot be compared is kept as the registry said it.
pub type Held = BTreeMap<String, Value>;

/// A release on GitHub, a draft or not.
pub struct GitHubRelease {
    pub draft: bool,
    pub commit: String,
    pub held: Held,
    /// The files in `held` whose upload did not end, as GitHub says itself.
    pub half: Vec<String>,
}

pub fn held(registry: Registry, version: &str, repository: &str) -> Result<Held, String> {
    match registry {
        Registry::CratesIo => crates(version),
        Registry::PyPi => pypi(version),
        Registry::Npm => npm(version),
        Registry::GitHub => {
            Ok(github(version, repository)?.map_or_else(Held::new, |release| release.held))
        }
    }
}

/// The body of an HTTPS answer: `None` for a 404. Any other than 200, a
/// redirect too, is an error. `header` is one, or `@` and a file of them.
pub fn get(url: &str, header: &str) -> Result<Option<Vec<u8>>, String> {
    let failed = |why: &dyn std::fmt::Display| format!("cannot read {url}: {why}");
    let dir = tempfile::tempdir().map_err(|error| failed(&error))?;
    let body = dir.path().join("body");
    let output = Command::new("curl")
        .args(["-q", "--proto", "=https", "--tlsv1.2", "-sS"])
        .args(["--retry", "3", "--max-time", "60"])
        .args(["-A", "callgate-release", "-H", header, "-o"])
        .arg(&body)
        .args(["-w", "%{http_code}", url])
        .env_remove("REGISTRY_TOKEN")
        .output()
        .map_err(|error| failed(&error))?;
    let code = String::from_utf8_lossy(&output.stdout).into_owned();
    match code.as_str() {
        "200" if output.status.success() => std::fs::read(&body)
            .map(Some)
            .map_err(|error| failed(&error)),
        "404" if output.status.success() => Ok(None),
        _ => {
            let said = String::from_utf8_lossy(&output.stderr);
            Err(failed(&format!("it answered {code} {}", said.trim())))
        }
    }
}

pub fn parse(what: &str, body: &[u8]) -> Result<Value, String> {
    serde_json::from_slice(body).map_err(|error| format!("{what} does not parse: {error}"))
}

/// A digest in hex from a registry that says SHA-256, or why it does not count.
fn sha256(digest: &Value, yanked: &Value) -> Value {
    // PyPI's `yanked` is the reason, when there is one.
    if !matches!(yanked, Value::Null | Value::Bool(false)) {
        return "yanked".into();
    }
    format!("sha256:{}", digest.as_str().unwrap_or("none")).into()
}

/// The sparse index: a file for each crate, a line for each version.
fn crates(version: &str) -> Result<Held, String> {
    let mut held = Held::new();
    for file in Registry::CratesIo.files(version)? {
        let name = crate_of(&file, version);
        let url = format!(
            "https://index.crates.io/{}/{}/{name}",
            &name[..2],
            &name[2..4]
        );
        let Some(body) = get(&url, "Accept: text/plain")? else {
            continue;
        };
        for line in body.split(|byte| *byte == b'\n').filter(|l| !l.is_empty()) {
            let one = parse(&url, line)?;
            let theirs = one["vers"]
                .as_str()
                .ok_or_else(|| format!("{url} has a line with no version"))?;
            if theirs == version {
                held.insert(file.clone(), sha256(&one["cksum"], &one["yanked"]));
            }
        }
    }
    Ok(held)
}

/// The crate a `.crate` file of `version` is of.
pub fn crate_of<'a>(file: &'a str, version: &str) -> &'a str {
    file.strip_suffix(&format!("-{version}.crate"))
        .unwrap_or(file)
}

/// PyPI's page of the project, as JSON (PEP 691).
fn pypi(version: &str) -> Result<Held, String> {
    const URL: &str = "https://pypi.org/simple/callgate-mcp/";
    let Some(body) = get(URL, "Accept: application/vnd.pypi.simple.v1+json")? else {
        return Ok(Held::new());
    };
    let page = parse(URL, &body)?;
    let files = page["files"]
        .as_array()
        .ok_or_else(|| format!("{URL} lists no files"))?;
    let version = python_version(version)?;
    let (wheel, sdist) = (
        format!("callgate_mcp-{version}-"),
        format!("callgate_mcp-{version}.tar.gz"),
    );
    let mut held = Held::new();
    for file in files {
        let name = file["filename"]
            .as_str()
            .ok_or_else(|| format!("{URL} has a file with no name"))?;
        if name.starts_with(&wheel) || name == sdist {
            let digest = sha256(&file["hashes"]["sha256"], &file["yanked"]);
            held.insert(name.to_owned(), digest);
        }
    }
    Ok(held)
}

/// npm's document of each package at this version.
fn npm(version: &str) -> Result<Held, String> {
    let packages = NPM_PLATFORMS
        .iter()
        .map(NpmPlatform::package)
        .chain(["callgate".to_owned()]);
    let mut held = Held::new();
    for (file, package) in Registry::Npm.files(version)?.into_iter().zip(packages) {
        let url = format!(
            "https://registry.npmjs.org/{}/{version}",
            package.replace('/', "%2f")
        );
        let Some(body) = get(&url, "Accept: application/json")? else {
            continue;
        };
        let one = parse(&url, &body)?;
        let integrity = one["dist"]["integrity"].as_str().unwrap_or("none");
        let digest = integrity
            .strip_prefix("sha512-")
            .and_then(|digest| STANDARD.decode(digest).ok())
            .map_or_else(
                || integrity.to_owned(),
                |digest| format!("sha512:{}", hex(&digest)),
            );
        held.insert(file, digest.into());
    }
    Ok(held)
}

/// The release of `version`, a draft too when the token may see one.
pub fn github(version: &str, repository: &str) -> Result<Option<GitHubRelease>, String> {
    let version = Version::parse(version)?.text;
    let query = format!("repos/{repository}/releases?per_page=100");
    let printed = run_in(
        Path::new("."),
        "gh",
        &["api", "--paginate", "--slurp", &query],
    )?;
    let pages = parse("GitHub's list of releases", printed.as_bytes())?;
    let mut all = Vec::new();
    for page in pages.as_array().ok_or("GitHub lists no releases")? {
        all.extend(page.as_array().ok_or("GitHub lists no releases")?);
    }
    all.retain(|release| release["tag_name"] == format!("v{version}"));
    let release = match all.as_slice() {
        [] => return Ok(None),
        [release] => release,
        _ => return Err(format!("GitHub has {} releases v{version}", all.len())),
    };
    let (mut held, mut half) = (Held::new(), Vec::new());
    for asset in release["assets"].as_array().ok_or("a release's files")? {
        let name = asset["name"].as_str().ok_or("a release's file's name")?;
        let digest = match asset["state"].as_str() {
            Some("uploaded") => asset["digest"].clone(),
            Some(_) => {
                half.push(name.to_owned());
                "not whole".into()
            }
            None => "of no known state".into(),
        };
        held.insert(name.to_owned(), digest);
    }
    Ok(Some(GitHubRelease {
        // What does not say it is a draft is out.
        draft: release["draft"] == true,
        commit: release["target_commitish"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        held,
        half,
    }))
}
