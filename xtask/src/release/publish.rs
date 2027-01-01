//! Criteria 3 to 6 of #538: each registry gets the files it does not hold,
//! each of them what the build recorded, and an upload is done when the
//! registry shows it with our digest.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use super::registries::{self, crate_of};
use super::{Answer, Registry, Version, lacking, read, recorded, run_in};
use crate::changelog;

/// PyPI's own check of a wheel's metadata, for the dry run.
const TWINE: &str = "twine==7.0.0";

/// What every command on a registry is given.
pub struct Release<'a> {
    pub registry: Registry,
    pub version: &'a str,
    /// The files of this registry, and no other file.
    pub built: &'a Path,
    /// What the build recorded, in `sha256sum`'s format.
    pub digests: &'a Path,
    pub repository: &'a str,
    pub commit: &'a str,
    /// The tree of the release.
    pub root: &'a Path,
    /// The record of the container image, which the notes name.
    pub image: Option<&'a Path>,
    /// How long an upload may take to show, and how often to ask.
    pub within: Duration,
    pub every: Duration,
}

impl Release<'_> {
    /// The files the registry does not hold, in order. Any it holds is ours.
    fn left(&self) -> Result<Vec<String>, String> {
        let held = registries::held(self.registry, self.version, self.repository)?;
        self.lacking(&held)
    }

    fn lacking(&self, held: &registries::Held) -> Result<Vec<String>, String> {
        lacking(self.registry, self.version, self.built, self.digests, held)
    }

    fn path(&self, name: &str) -> Result<PathBuf, String> {
        self.built
            .join(name)
            .canonicalize()
            .map_err(|error| format!("cannot read {name}: {error}"))
    }

    pub fn publish(&self) -> Answer {
        match self.registry {
            Registry::PyPi => {
                return Err("PyPI's own action uploads what `release stage pypi` gives".to_owned());
            }
            Registry::GitHub => return self.publish_on_github(),
            Registry::CratesIo => {
                let left = self.left()?;
                if !left.is_empty() {
                    self.cargo(&left, false)?;
                }
            }
            Registry::Npm => {
                for name in self.left()? {
                    let path = self.path(&name)?.display().to_string();
                    said(self.npm(&path, "--provenance")?);
                    self.wait(|left| !left.contains(&name))?;
                }
            }
        }
        self.confirm()
    }

    /// Whether the registry shows every file, each with our digest.
    pub fn confirm(&self) -> Answer {
        self.wait(<[String]>::is_empty)
    }

    /// An answer that cannot be read is asked again. One that has another file
    /// under our name is the end.
    fn wait(&self, done: impl Fn(&[String]) -> bool) -> Answer {
        let start = Instant::now();
        loop {
            let why = match registries::held(self.registry, self.version, self.repository) {
                Err(why) => why,
                Ok(held) => {
                    let left = self.lacking(&held)?;
                    if done(&left) {
                        return Ok(String::new());
                    }
                    format!("it does not show {}", left.join(", "))
                }
            };
            if start.elapsed() + self.every > self.within {
                return Err(format!(
                    "{} s after the upload: {why}",
                    self.within.as_secs()
                ));
            }
            thread::sleep(self.every);
        }
    }

    /// `npm publish` of one package. npm takes a pre-release only under a tag,
    /// and `latest` stays the last release: a plain install takes that one.
    fn npm(&self, path: &str, how: &str) -> Answer {
        let mut args = vec!["publish", path, "--access", "public"];
        args.extend(["--ignore-scripts", how]);
        if !Version::parse(self.version)?.pre.is_empty() {
            args.extend(["--tag", "next"]);
        }
        run_in(self.root, "npm", &args)
    }

    /// Cargo makes each `.crate` again to upload it, so what it makes is held
    /// to what the build recorded before the first one goes out.
    fn cargo(&self, files: &[String], dry_run: bool) -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|error| format!("no directory: {error}"))?;
        let recorded = recorded(self.digests)?;
        let mut args = vec!["--locked", "--no-verify", "--target-dir"];
        let target = dir.path().display().to_string();
        args.push(&target);
        for file in files {
            args.extend(["-p", crate_of(file, self.version)]);
        }
        let packaged = Command::new("cargo")
            .arg("package")
            .args(&args)
            .current_dir(self.root)
            // It uploads nothing, so it is not given the token.
            .env_remove("CARGO_REGISTRY_TOKEN")
            .status()
            .map_err(|error| format!("cannot run cargo package: {error}"))?;
        if !packaged.success() {
            return Err("cargo package failed".to_owned());
        }
        for file in files {
            let made = super::sha256(&read(&dir.path().join("package").join(file))?);
            if recorded.get(file) != Some(&made) {
                return Err(format!("cargo makes another {file} than the build did"));
            }
        }
        let more: &[&str] = if dry_run { &["--dry-run"] } else { &[] };
        let published = Command::new("cargo")
            .arg("publish")
            .args(more)
            .args(&args)
            .current_dir(self.root)
            .status()
            .map_err(|error| format!("cannot run cargo publish: {error}"))?;
        if !published.success() {
            return Err("cargo publish failed".to_owned());
        }
        Ok(())
    }

    /// A draft gets every file, and is published when it holds them all: the
    /// tag comes with it, and nothing can be added to it after.
    fn publish_on_github(&self) -> Answer {
        let version = Version::parse(self.version)?;
        let tag = format!("v{}", self.version);
        let on = ["--repo", self.repository];
        let gh = |args: &[&str]| run_in(self.root, "gh", &[args, &on[..]].concat()).map(said);
        let mut release = registries::github(self.version, self.repository)?;
        // Half an upload is a file that is lacking. Below, a release that is
        // out or is another commit's stops here; in our own draft it is taken
        // out and made again.
        let mut half = Vec::new();
        if let Some(release) = &mut release {
            let ours = self.registry.files(self.version)?;
            half.append(&mut release.half);
            half.retain(|name| ours.contains(name));
            release.held.retain(|name, _| !half.contains(name));
        }
        let left = match &release {
            None => self.lacking(&registries::Held::new())?,
            Some(release) => self.lacking(&release.held)?,
        };
        match release {
            Some(release) if !release.draft => {
                return match left.as_slice() {
                    [] => Ok(String::new()),
                    left => Err(format!("{tag} is out, and lacks {}", left.join(", "))),
                };
            }
            Some(release) if release.commit != self.commit => {
                return Err(format!(
                    "there is a draft {tag} of {}, and this is {}",
                    release.commit, self.commit
                ));
            }
            Some(_) => {}
            None => {
                let dir = tempfile::tempdir().map_err(|error| format!("no directory: {error}"))?;
                let notes = dir.path().join("notes.md");
                let mut text = changelog::section_of(self.root, self.version)?;
                if let Some(record) = self.image {
                    let image = super::image::name(record)?;
                    let _ = write!(text, "\n\nContainer image: `{image}`\n");
                }
                fs::write(&notes, text)
                    .map_err(|error| format!("cannot write the notes: {error}"))?;
                let notes = notes.display().to_string();
                let mut args = vec!["release", "create", &tag, "--draft"];
                args.extend(["--target", self.commit, "--title", &tag]);
                args.extend(["--notes-file", &notes]);
                if !version.pre.is_empty() {
                    args.push("--prerelease");
                }
                gh(&args)?;
            }
        }
        for name in &half {
            gh(&["release", "delete-asset", &tag, name, "--yes"])?;
        }
        for name in &left {
            let path = self.path(name)?.display().to_string();
            gh(&["release", "upload", &tag, &path])?;
        }
        self.confirm()?;
        gh(&["release", "edit", &tag, "--draft=false"])?;
        Ok(String::new())
    }

    /// The files PyPI does not hold, copied into `out` for its action.
    pub fn stage(&self, out: &Path) -> Answer {
        let left = self.left()?;
        let failed = |error: std::io::Error| format!("cannot write {}: {error}", out.display());
        if out.exists() && fs::read_dir(out).map_err(failed)?.next().is_some() {
            return Err(format!("{} is not empty", out.display()));
        }
        fs::create_dir_all(out).map_err(failed)?;
        for name in &left {
            fs::copy(self.path(name)?, out.join(name)).map_err(failed)?;
        }
        Ok(format!("any={}\n", !left.is_empty()))
    }

    /// The registry's own dry run of each file it holds nothing under the name
    /// of: a dry run's build is not what an earlier release published.
    pub fn dry_run(&self) -> Answer {
        let all = self.lacking(&registries::Held::new())?;
        let held = registries::held(self.registry, self.version, self.repository)?;
        let (there, left): (Vec<_>, Vec<_>) =
            all.into_iter().partition(|name| held.contains_key(name));
        for name in there {
            eprintln!("{name}: the registry has one, so there is no dry run of it");
        }
        if left.is_empty() {
            return Ok(String::new());
        }
        let paths = left
            .iter()
            .map(|name| Ok(self.path(name)?.display().to_string()))
            .collect::<Result<Vec<_>, String>>()?;
        match self.registry {
            Registry::CratesIo => self.cargo(&left, true)?,
            Registry::PyPi => {
                let mut args = vec![TWINE, "check", "--strict"];
                args.extend(paths.iter().map(String::as_str));
                said(run_in(self.root, "uvx", &args)?);
            }
            Registry::Npm => {
                for path in &paths {
                    said(self.npm(path, "--dry-run")?);
                }
            }
            Registry::GitHub => return Err("GitHub has no dry run of a release".to_owned()),
        }
        Ok(String::new())
    }
}

/// A tool's own words, for the run's log.
#[allow(clippy::needless_pass_by_value)]
fn said(output: String) {
    eprint!("{output}");
}

/// Criterion 4: a table, in Markdown, of each file and whether its registry
/// holds it now. It answers whatever happened, so it never fails.
pub fn summary(version: &str, files: &Path, digests: &Path, repository: &str) -> Answer {
    let mut text = format!("## callgate {version}\n\n| Where | File | Now |\n|---|---|---|\n");
    for (registry, name) in Registry::ALL {
        let held = registries::held(registry, version, repository);
        for file in registry.files(version)? {
            let now = match &held {
                Err(_) => "**not known**: the registry could not be read".to_owned(),
                Ok(held) => match held.get(&file) {
                    None => "**not published**".to_owned(),
                    Some(theirs) => match registry.ours(files, digests, &file) {
                        Err(_) => "**not known**: this run has no such file".to_owned(),
                        Ok(ours) if theirs.as_str() == Some(&ours) => "published".to_owned(),
                        Ok(_) => "**another file** is there".to_owned(),
                    },
                },
            };
            let _ = writeln!(text, "| {name} | `{file}` | {now} |");
        }
        if let Err(why) = held {
            eprintln!("{why}");
        }
    }
    Ok(text)
}
