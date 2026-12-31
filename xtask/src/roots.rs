//! `cargo xtask package roots <file>` (OPS-004, #692): the container image's
//! CA roots. The image is built on nothing, so its roots are Mozilla's as
//! `webpki-root-certs` packages them, at the version `Cargo.lock` has: a newer
//! crate brings newer roots at the next release.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use webpki_root_certs::TLS_SERVER_ROOT_CERTS;

/// The crate the roots come from.
const CRATE: &str = "webpki-root-certs";

/// The characters on a line of PEM (RFC 7468).
const LINE: usize = 64;

/// The locked version of [`CRATE`], from the text of `Cargo.lock`.
fn locked_version(lock: &str) -> Option<&str> {
    let named = format!("name = \"{CRATE}\"");
    lock.split("[[package]]")
        .find(|package| package.lines().any(|line| line == named))?
        .lines()
        .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
}

/// Every root of the crate as one PEM bundle, in the crate's order, below a
/// line that says where they come from.
fn bundle(version: &str) -> String {
    let mut out = format!(
        "# Mozilla's root certificates, from the crate {CRATE} {version},\n\
         # under CDLA-Permissive-2.0. Made by `cargo xtask package roots`.\n"
    );
    for root in TLS_SERVER_ROOT_CERTS {
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        let encoded = STANDARD.encode(root);
        let mut rest = encoded.as_str();
        while !rest.is_empty() {
            let (line, after) = rest.split_at(rest.len().min(LINE));
            let _ = writeln!(out, "{line}");
            rest = after;
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out
}

/// Writes the bundle to `out`.
pub fn run(root: &Path, out: &Path) -> ExitCode {
    let lock = root.join("Cargo.lock");
    let text = match fs::read_to_string(&lock) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("error: cannot read {}: {error}", lock.display());
            return ExitCode::FAILURE;
        }
    };
    let Some(version) = locked_version(&text) else {
        eprintln!("error: {} has no {CRATE}", lock.display());
        return ExitCode::FAILURE;
    };
    if let Err(error) = fs::write(out, bundle(version)) {
        eprintln!("error: cannot write {}: {error}", out.display());
        return ExitCode::FAILURE;
    }
    println!(
        "wrote {}: {} roots of {CRATE} {version}",
        out.display(),
        TLS_SERVER_ROOT_CERTS.len()
    );
    ExitCode::SUCCESS
}
