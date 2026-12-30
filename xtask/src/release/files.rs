//! The files of the GitHub release (#538): each platform's archive, and the
//! installer that takes one.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::{Answer, Registry, Version, read, recorded, sbom, sha256};
use crate::package::{BINARIES, NPM_PLATFORMS};

const TEMPLATE: &str = "packaging/install.sh";
const INSTALLER: &str = "callgate-installer.sh";
/// The digest of every other file, as `sha256sum` writes them.
pub const SUMS: &str = "SHA256SUMS";

/// What the GitHub release holds.
pub fn release_files(version: &str) -> Vec<String> {
    let targets = || NPM_PLATFORMS.iter().map(|platform| platform.target);
    targets()
        .map(|target| archive_name(version, target))
        .chain([INSTALLER.to_owned()])
        .chain(targets().flat_map(|target| {
            BINARIES
                .iter()
                .map(move |binary| sbom::sbom_name(binary, version, target))
        }))
        .chain([SUMS.to_owned()])
        .collect()
}

/// The files other jobs make and record, the build's and the SBOMs', with the
/// registry each goes to. The job that has them all makes [`INSTALLER`] and
/// [`SUMS`], and no other.
fn built(version: &str) -> Result<BTreeMap<String, &'static str>, String> {
    let mut all = BTreeMap::new();
    for (registry, dir) in Registry::ALL {
        for name in registry.files(version)? {
            if name != INSTALLER && name != SUMS {
                all.insert(name, dir);
            }
        }
    }
    Ok(all)
}

/// `release digests`: what a build job records of its files, by name.
pub fn digests(files: &[&str]) -> Answer {
    let mut lines = String::new();
    for file in files {
        let path = Path::new(file);
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        lines += &format!("{}  {name}\n", sha256(&read(path)?));
    }
    Ok(lines)
}

/// `release collect`: takes each file other jobs make out of `from`, where its
/// jobs' uploads are, into a directory for each registry. Each is there once,
/// with the digest its job recorded in `digests`, and nothing else is recorded.
pub fn collect(version: &str, from: &Path, digests: &Path, out: &Path) -> Answer {
    let wanted = built(version)?;
    let recorded = recorded(digests)?;
    if let Some(stray) = recorded.keys().find(|name| !wanted.contains_key(*name)) {
        return Err(format!("the build recorded {stray}, which is on no list"));
    }
    let mut found: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut left = vec![from.to_owned()];
    let failed = |error: std::io::Error| format!("cannot read the build's files: {error}");
    while let Some(dir) = left.pop() {
        for entry in fs::read_dir(&dir).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type().map_err(failed)?.is_dir() {
                left.push(entry.path());
            } else if wanted.contains_key(&name)
                && found.insert(name.clone(), entry.path()).is_some()
            {
                return Err(format!("the build has {name} twice"));
            }
        }
    }
    for (name, dir) in &wanted {
        let path = found
            .get(name)
            .ok_or_else(|| format!("the build has no {name}"))?;
        let bytes = read(path)?;
        if recorded.get(name) != Some(&sha256(&bytes)) {
            return Err(format!("{name} is not the file its job recorded"));
        }
        let failed = |error: std::io::Error| format!("cannot write {name}: {error}");
        fs::create_dir_all(out.join(dir)).map_err(failed)?;
        fs::write(out.join(dir).join(name), bytes).map_err(failed)?;
    }
    Ok(String::new())
}

/// `release sums`: the digest of every file of the release but the list
/// itself, by name. Each registry's directory holds its files and no other. A
/// file has the digest its job recorded in `digests`, or there is no list: one
/// that was changed since is not published. Only the installer is made here.
pub fn sums(version: &str, files: &Path, digests: &Path) -> Answer {
    let recorded = recorded(digests)?;
    let mut all = BTreeMap::new();
    for (registry, dir) in Registry::ALL {
        let names = registry.files(version)?;
        let dir = files.join(dir);
        for entry in fs::read_dir(&dir).map_err(|error| format!("{}: {error}", dir.display()))? {
            let name = entry.map_err(|error| error.to_string())?.file_name();
            if !names.iter().any(|known| name == known.as_str()) {
                return Err(format!("{} is on no list", dir.join(name).display()));
            }
        }
        for name in names.into_iter().filter(|name| name != SUMS) {
            let digest = sha256(&read(&dir.join(&name))?);
            match recorded.get(&name) {
                Some(theirs) if *theirs == digest => {}
                None if name == INSTALLER => {}
                Some(_) => return Err(format!("{name} is not the file its job recorded")),
                None => return Err(format!("no job recorded {name}")),
            }
            all.insert(name, digest);
        }
    }
    let lines = all
        .iter()
        .map(|(name, digest)| format!("{digest}  {name}\n"));
    Ok(lines.collect())
}

/// The archive of `version` for a Rust `target`.
pub fn archive_name(version: &str, target: &str) -> String {
    format!("callgate-{version}-{target}.tar.gz")
}

/// `release installer`: the script with the version and each archive's
/// checksum in it, as the build recorded them in `digests`. Every place in the
/// script is filled once, or there is no script.
pub fn installer(root: &Path, version: &str, digests: &Path, out: &Path) -> Answer {
    let version = Version::parse(version)?.text;
    let recorded = recorded(digests)?;
    let mut text = fs::read_to_string(root.join(TEMPLATE))
        .map_err(|error| format!("cannot read {TEMPLATE}: {error}"))?;
    let mut places = vec![("@VERSION@".to_owned(), version.clone())];
    for platform in NPM_PLATFORMS {
        let name = archive_name(&version, platform.target);
        let digest = recorded
            .get(&name)
            .ok_or_else(|| format!("the build recorded no {name}"))?;
        places.push((format!("@SHA256:{}@", platform.target), digest.clone()));
    }
    for (place, value) in places {
        if text.matches(&place).count() != 1 {
            return Err(format!("{TEMPLATE} does not hold {place} once"));
        }
        text = text.replace(&place, &value);
    }
    if text.contains("@SHA256:") {
        return Err(format!("{TEMPLATE} has a target that no release has"));
    }
    fs::write(out, text).map_err(|error| format!("cannot write {}: {error}", out.display()))?;
    Ok(String::new())
}
