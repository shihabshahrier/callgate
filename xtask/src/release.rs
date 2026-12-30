//! `cargo xtask release` (TRU-004, #538): every decision of the release
//! workflow, so that `release.yml` decides nothing itself.
//!
//! - `decide`: whether a run is a release, a dry run, or neither.
//! - `list`: the files each registry gets, in the order it gets them.
//! - `missing`: which of them a registry does not hold yet.
//! - `digests`, `collect`, `sums`: the files, from the build's jobs, and their digests.
//! - `publish`, `stage`, `confirm`, `dry-run`: what a registry is given.
//! - `summary`: what is published and what is not.
//! - `installer`: the installer, with the version and the checksums in it.
//! - `sboms`: an SBOM for each binary and target.
//! - `image`: the container image, from its index to `latest`.
//! - `wait-ci`: whether the commit's own CI on `main` passed.
//! - `prepare`: the version and the changelog of the next release, in the tree.
//!
//! A command writes its answer to stdout only once all of it is known, and
//! says why on stderr. What cannot be read or known is a refusal: the workflow
//! stops there, and "Re-run failed jobs" finishes the release.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use toml::de::DeTable;

use crate::package::{NPM_PLATFORMS, PUBLISHED_CRATES};

mod ci;
pub mod files;
mod image;
mod prepare;
mod publish;
mod registries;
mod sbom;

const MAIN: &str = "refs/heads/main";

/// `Ok` is what goes to stdout, `Err` why there is no answer.
type Answer = Result<String, String>;

/// `cargo xtask release <args>`, or `None` for arguments it does not take.
pub fn run(args: &[&str]) -> Option<ExitCode> {
    let answer = match args {
        ["decide", rest @ ..] => decide(&options(
            rest,
            &["root", "event", "ref", "before", "version", "dry-run"],
        )?),
        ["list", registry, "--version", version] => {
            Registry::named(registry)?.files(version).map(lines)
        }
        ["missing", registry, rest @ ..] => {
            let given = options(rest, &["version", "built", "digests", "held"])?;
            let registry = Registry::named(registry)?;
            missing(
                registry,
                given.get("version")?,
                Path::new(given.get("built")?),
                Path::new(given.get("digests")?),
                Path::new(given.get("held")?),
            )
        }
        [
            verb @ ("publish" | "stage" | "confirm" | "dry-run"),
            registry,
            rest @ ..,
        ] => on_registry(verb, registry, rest)?,
        ["collect", rest @ ..] => {
            let given = options(rest, &["version", "from", "digests", "out"])?;
            files::collect(
                given.get("version")?,
                Path::new(given.get("from")?),
                Path::new(given.get("digests")?),
                Path::new(given.get("out")?),
            )
        }
        ["digests", files @ ..] if !files.is_empty() => files::digests(files),
        ["sums", rest @ ..] => {
            let given = options(rest, &["version", "files", "digests"])?;
            files::sums(
                given.get("version")?,
                Path::new(given.get("files")?),
                Path::new(given.get("digests")?),
            )
        }
        ["summary", rest @ ..] => {
            let given = options(rest, &["version", "files", "digests", "repository"])?;
            publish::summary(
                given.get("version")?,
                Path::new(given.get("files")?),
                Path::new(given.get("digests")?),
                given.get("repository")?,
            )
        }
        ["installer", rest @ ..] => {
            let given = options(rest, &["root", "version", "digests", "out"])?;
            files::installer(
                Path::new(given.get("root").copied().unwrap_or(".")),
                given.get("version")?,
                Path::new(given.get("digests")?),
                Path::new(given.get("out")?),
            )
        }
        ["sboms", rest @ ..] => {
            let given = options(rest, &["root", "version", "out"])?;
            let root = Path::new(given.get("root").copied().unwrap_or("."));
            sbom::run(root, given.get("version")?, Path::new(given.get("out")?))
        }
        ["image", "make", rest @ ..] => {
            let given = options(rest, &["version", "built", "digests", "out"])?;
            image::make(
                given.get("version")?,
                Path::new(given.get("built")?),
                Path::new(given.get("digests")?),
                Path::new(given.get("out")?),
            )
        }
        [
            "image",
            verb @ ("publish" | "finish" | "dry-run"),
            rest @ ..,
        ] => {
            let mut known = vec!["version", "layout", "digests"];
            if *verb != "dry-run" {
                known.extend(["seconds", "every"]);
            }
            let given = options(rest, &known)?;
            let seconds = |name: &str| match given.get(name) {
                None if *verb == "dry-run" => Some(Duration::ZERO),
                text => text?.parse().ok().map(Duration::from_secs),
            };
            let image = image::Image {
                version: given.get("version")?,
                layout: Path::new(given.get("layout")?),
                digests: Path::new(given.get("digests")?),
                within: seconds("seconds")?,
                every: seconds("every")?,
            };
            match *verb {
                "publish" => image.publish(),
                "finish" => image.finish(),
                _ => image.dry_run(),
            }
        }
        ["image", "login", "--out", out] => image::login(Path::new(out)),
        ["image", "status", rest @ ..] => {
            let given = options(rest, &["version", "digests"])?;
            image::status(given.get("version")?, Path::new(given.get("digests")?))
        }
        ["prepare", version, rest @ ..] => {
            let given = options(rest, &["root", "date"])?;
            let root = Path::new(given.get("root").copied().unwrap_or("."));
            prepare::run(root, version, given.get("date").copied())
        }
        ["wait-ci", rest @ ..] => {
            let given = options(rest, &["repository", "commit", "seconds", "every"])?;
            let seconds = |name: &str| given.get(name)?.parse().ok().map(Duration::from_secs);
            ci::wait(
                given.get("repository")?,
                given.get("commit")?,
                seconds("seconds")?,
                seconds("every")?,
            )
        }
        _ => return None,
    };
    Some(match answer {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("error: {why}");
            ExitCode::FAILURE
        }
    })
}

/// The commands that work on one registry and the files it gets.
fn on_registry(verb: &str, registry: &str, rest: &[&str]) -> Option<Answer> {
    let mut known = vec!["version", "built", "digests", "repository", "commit"];
    known.extend(["root", "seconds", "every"]);
    if verb == "stage" {
        known.push("out");
    }
    if (verb, registry) == ("publish", "github") {
        known.push("image");
    }
    let given = options(rest, &known)?;
    let seconds = |name: &str| given.get(name)?.parse().ok().map(Duration::from_secs);
    let release = publish::Release {
        registry: Registry::named(registry)?,
        version: given.get("version")?,
        built: Path::new(given.get("built")?),
        digests: Path::new(given.get("digests")?),
        repository: given.get("repository")?,
        commit: given.get("commit")?,
        root: Path::new(given.get("root").copied().unwrap_or(".")),
        image: given.get("image").map(Path::new),
        within: seconds("seconds")?,
        every: seconds("every")?,
    };
    Some(match verb {
        "publish" => release.publish(),
        "stage" => release.stage(Path::new(given.get("out")?)),
        "confirm" => release.confirm(),
        _ => release.dry_run(),
    })
}

/// `--name value` pairs, each name one of `known` and there once.
fn options<'a>(args: &[&'a str], known: &[&str]) -> Option<BTreeMap<&'a str, &'a str>> {
    let mut found = BTreeMap::new();
    for pair in args.chunks(2) {
        let [name, value] = pair else { return None };
        let name = name.strip_prefix("--")?;
        if !known.contains(&name) || found.insert(name, *value).is_some() {
            return None;
        }
    }
    Some(found)
}

fn lines(names: Vec<String>) -> String {
    names.iter().map(|name| format!("{name}\n")).collect()
}

// ---- versions ------------------------------------------------------------------------------

/// A SemVer version with no build metadata, ordered as SemVer orders them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    text: String,
    numbers: [u64; 3],
    /// The parts of a pre-release; none for a release.
    pre: Vec<String>,
}

impl Version {
    pub fn parse(text: &str) -> Result<Self, String> {
        Self::read(text).ok_or_else(|| {
            format!("{text:?} is not a version as `1.2.3` or `1.2.3-rc.1`, so it is not released")
        })
    }

    fn read(text: &str) -> Option<Self> {
        let (numbers, pre) = match text.split_once('-') {
            Some((numbers, pre)) => (numbers, Some(pre)),
            None => (text, None),
        };
        let numbers: Vec<u64> = numbers.split('.').map(number).collect::<Option<_>>()?;
        let pre = match pre {
            None => Vec::new(),
            Some(pre) => pre
                .split('.')
                .map(|part| {
                    let plain = !part.is_empty()
                        && part
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
                    let digits = part.bytes().all(|byte| byte.is_ascii_digit());
                    (plain && (!digits || number(part).is_some())).then(|| part.to_owned())
                })
                .collect::<Option<_>>()?,
        };
        Some(Self {
            text: text.to_owned(),
            numbers: numbers.try_into().ok()?,
            pre,
        })
    }
}

/// A number with no sign and no leading zero.
fn number(text: &str) -> Option<u64> {
    let plain = text.bytes().all(|byte| byte.is_ascii_digit());
    (plain && (text == "0" || !text.starts_with('0')))
        .then(|| text.parse().ok())
        .flatten()
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        // A release is above its own pre-releases.
        let released = |version: &Self| version.pre.is_empty();
        self.numbers
            .cmp(&other.numbers)
            .then_with(|| released(self).cmp(&released(other)))
            .then_with(|| {
                let parts = self.pre.iter().zip(&other.pre);
                parts
                    .map(|(own, their)| match (number(own), number(their)) {
                        (Some(own), Some(their)) => own.cmp(&their),
                        // A number is below a word.
                        (Some(_), None) => Ordering::Less,
                        (None, Some(_)) => Ordering::Greater,
                        (None, None) => own.cmp(their),
                    })
                    .find(|order| order.is_ne())
                    .unwrap_or_else(|| self.pre.len().cmp(&other.pre.len()))
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The workspace version in the text of a `Cargo.toml`.
fn workspace_version(manifest: &str) -> Result<Version, String> {
    let manifest =
        DeTable::parse(manifest).map_err(|error| format!("Cargo.toml does not parse: {error}"))?;
    let version = manifest
        .get_ref()
        .get("workspace")
        .and_then(|workspace| workspace.get_ref().get("package"))
        .and_then(|package| package.get_ref().get("version"))
        .and_then(|version| version.get_ref().as_str())
        .ok_or("Cargo.toml has no workspace.package.version")?;
    Version::parse(version)
}

// ---- decide --------------------------------------------------------------------------------

/// Criterion 1. A push to `main` that raised the workspace version is a
/// release, and so is a dispatch on `main` that names the tree's version, to
/// finish one that stopped. Neither is when the version has its tag, which is
/// made last, or is not above the latest. A dry run builds and never publishes.
fn decide(given: &BTreeMap<&str, &str>) -> Answer {
    let option = |name: &str| given.get(name).copied().unwrap_or("");
    let root = Path::new(given.get("root").copied().unwrap_or("."));
    let manifest = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|error| format!("cannot read Cargo.toml: {error}"))?;
    let version = workspace_version(&manifest)?;
    let answer = |build: bool, publish: bool| {
        Ok(format!(
            "build={build}\npublish={publish}\nversion={}\n",
            version.text
        ))
    };
    let nothing = |why: String| {
        eprintln!("nothing to release: {why}");
        answer(false, false)
    };

    let event = option("event");
    let dry_run = match (event, option("dry-run")) {
        ("workflow_dispatch", "true") => true,
        ("workflow_dispatch", "false") | ("push", "") => false,
        ("workflow_dispatch" | "push", other) => {
            return Err(format!("dry-run is {other:?} on the event {event}"));
        }
        _ => return Err(format!("the event {event:?} releases nothing")),
    };
    if event == "workflow_dispatch" && option("version") != version.text {
        return Err(format!(
            "the version asked for is {:?}, and the tree's is {}",
            option("version"),
            version.text
        ));
    }
    if dry_run {
        eprintln!("a dry run of {}: nothing is published", version.text);
        return answer(true, false);
    }
    if option("ref") != MAIN {
        return Err(format!(
            "only {MAIN} publishes, and this is {:?}",
            option("ref")
        ));
    }
    if event == "push" {
        let was = version_at(root, option("before"))?;
        if was == version {
            return nothing(format!(
                "this push does not change the version, {}",
                was.text
            ));
        }
        // The revert of a release that failed, for one.
        if was > version {
            return nothing(format!(
                "this push lowers the version, from {} to {}",
                was.text, version.text
            ));
        }
    }
    let tags = release_tags(root)?;
    if let Some(latest) = tags.iter().max().filter(|latest| **latest >= version) {
        return nothing(format!(
            "{} is not above the latest release, v{}",
            version.text, latest.text
        ));
    }
    eprintln!("a release: {}", version.text);
    answer(true, true)
}

/// The workspace version at the commit `before`, which `main` was at.
fn version_at(root: &Path, before: &str) -> Result<Version, String> {
    let whole = before.len() == 40 && before.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !whole {
        return Err(format!("before is {before:?}, not a commit"));
    }
    let manifest = git(root, &["show", &format!("{before}:Cargo.toml")])
        .map_err(|error| format!("what the version was before, at {before}: {error}"))?;
    workspace_version(&manifest)
}

/// The versions with a release tag. A `v` and a digit begin one, and one that
/// is no version is refused: the latest release would not be known.
fn release_tags(root: &Path) -> Result<Vec<Version>, String> {
    git(root, &["tag", "--list", "v[0-9]*"])?
        .lines()
        .map(|tag| {
            Version::parse(tag.trim_start_matches('v'))
                .map_err(|error| format!("the tag {tag}: {error}"))
        })
        .collect()
}

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    run_in(root, "git", args)
}

/// What a command wrote, run in `root`.
fn run_in(root: &Path, program: &str, args: &[&str]) -> Result<String, String> {
    let what = format!("{program} {}", args[0]);
    let output = Command::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|error| format!("cannot run {what}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{what} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| format!("{what} wrote no text"))
}

// ---- list ----------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registry {
    CratesIo,
    PyPi,
    Npm,
    GitHub,
}

impl Registry {
    /// In the order they are published, each as its files' directory is named.
    pub const ALL: [(Self, &'static str); 4] = [
        (Self::CratesIo, "crates-io"),
        (Self::PyPi, "pypi"),
        (Self::Npm, "npm"),
        (Self::GitHub, "github"),
    ];

    fn named(name: &str) -> Option<Self> {
        let all = Self::ALL.iter();
        all.copied()
            .find(|(_, known)| *known == name)
            .map(|(registry, _)| registry)
    }

    /// The files this registry gets for `version`, in the order it gets them:
    /// each crate after what it depends on, npm's root package after the
    /// platform packages it names.
    pub fn files(self, version: &str) -> Result<Vec<String>, String> {
        let version = Version::parse(version)?.text;
        Ok(match self {
            Self::CratesIo => PUBLISHED_CRATES
                .iter()
                .map(|name| format!("{name}-{version}.crate"))
                .collect(),
            Self::PyPi => {
                let version = python_version(&version)?;
                NPM_PLATFORMS
                    .iter()
                    .map(|platform| {
                        format!("callgate_mcp-{version}-py3-none-{}.whl", platform.wheel_tag)
                    })
                    .collect()
            }
            Self::Npm => NPM_PLATFORMS
                .iter()
                .map(|platform| format!("shahriar-labs-callgate-{}-{version}.tgz", platform.name))
                .chain([format!("callgate-{version}.tgz")])
                .collect(),
            Self::GitHub => files::release_files(&version),
        })
    }

    /// The digest this registry gives of a file, as `missing` compares it.
    fn digest(self, bytes: &[u8]) -> String {
        match self {
            Self::CratesIo | Self::PyPi | Self::GitHub => format!("sha256:{}", sha256(bytes)),
            Self::Npm => format!("sha512:{}", hex(&Sha512::digest(bytes))),
        }
    }

    /// The digest of `name` among the files of every registry, once it is
    /// what the build recorded.
    fn ours(self, files: &Path, digests: &Path, name: &str) -> Answer {
        let (_, dir) = Self::ALL[self as usize];
        let bytes = read(&files.join(dir).join(name))?;
        if recorded_for(self, digests)?.get(name) != Some(&sha256(&bytes)) {
            return Err(format!("{name} is not the file the build recorded"));
        }
        Ok(self.digest(&bytes))
    }
}

/// The version as a wheel's name has it: `0.2.0-rc.1` is `0.2.0rc1` there.
fn python_version(version: &str) -> Result<String, String> {
    let Some((release, pre)) = version.split_once('-') else {
        return Ok(version.to_owned());
    };
    let (kind, count) = pre.split_once('.').unwrap_or((pre, ""));
    let short = match kind {
        "alpha" => "a",
        "beta" => "b",
        "rc" => "rc",
        _ => "",
    };
    match number(count) {
        Some(count) if !short.is_empty() => Ok(format!("{release}{short}{count}")),
        _ => Err(format!(
            "{version}: PyPI takes a pre-release as alpha.N, beta.N or rc.N"
        )),
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// ---- missing -------------------------------------------------------------------------------

fn missing(registry: Registry, version: &str, built: &Path, digests: &Path, held: &Path) -> Answer {
    let held = serde_json::from_slice(&read(held)?)
        .map_err(|error| format!("what the registry holds does not parse: {error}"))?;
    lacking(registry, version, built, digests, &held).map(lines)
}

/// Criterion 5, and points 3 and 4 of 8214024108. The files of `registry` that
/// it does not hold, in order. `built` is the directory of the files to
/// publish: exactly the list's, each with the digest the build recorded in
/// `digests` (`sha256sum`'s format). `held` is what the registry has of this
/// version, `{file: "<algorithm>:<hex>"}`: a file it holds is left out only
/// when that digest is the file's, and any other stops the release.
fn lacking(
    registry: Registry,
    version: &str,
    built: &Path,
    digests: &Path,
    held: &BTreeMap<String, Value>,
) -> Result<Vec<String>, String> {
    let names = registry.files(version)?;
    let recorded = recorded_for(registry, digests)?;
    for entry in fs::read_dir(built).map_err(|error| format!("cannot read the files: {error}"))? {
        let name = entry
            .map_err(|error| format!("cannot read the files: {error}"))?
            .file_name();
        if !names.iter().any(|known| name == known.as_str()) {
            return Err(format!("{} is not on this registry's list", name.display()));
        }
    }
    if let Some(stray) = held.keys().find(|name| !names.contains(name)) {
        return Err(format!(
            "the registry holds {stray} for {version}, which this build does not make"
        ));
    }
    let mut left = Vec::new();
    for name in names {
        let bytes = read(&built.join(&name))?;
        if recorded.get(&name) != Some(&sha256(&bytes)) {
            return Err(format!("{name} is not the file the build recorded"));
        }
        match held.get(&name) {
            None => left.push(name),
            Some(theirs) if theirs.as_str() == Some(&registry.digest(&bytes)) => {
                eprintln!("{name}: the registry has it, and it is this build's");
            }
            Some(theirs) => {
                return Err(format!(
                    "the registry has a {name} that is not this build's (it says {theirs})"
                ));
            }
        }
    }
    Ok(left)
}

/// The recorded digests; GitHub gets the record itself too.
fn recorded_for(registry: Registry, path: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut found = recorded(path)?;
    if registry == Registry::GitHub {
        found.insert(files::SUMS.to_owned(), sha256(&read(path)?));
    }
    Ok(found)
}

/// The files and SHA-256 digests in the text of `sha256sum`.
fn recorded(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let mut found = BTreeMap::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        let (digest, name) = line
            .split_once("  ")
            .ok_or_else(|| format!("{line:?} is not a digest and a file"))?;
        let lower = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        if digest.len() != 64 || !digest.bytes().all(lower) {
            return Err(format!("{digest:?} is not the SHA-256 digest of {name}"));
        }
        if found.insert(name.to_owned(), digest.to_owned()).is_some() {
            return Err(format!("{name} is recorded twice"));
        }
    }
    Ok(found)
}
