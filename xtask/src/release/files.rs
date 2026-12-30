//! The files of the GitHub release (#538): each platform's archive, and the
//! installer that takes one.

use std::fs;
use std::path::Path;

use super::{Answer, Version, recorded};
use crate::package::NPM_PLATFORMS;

const TEMPLATE: &str = "packaging/install.sh";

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
