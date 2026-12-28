//! #692 (OPS-004): `cargo xtask package roots <file>` writes the container
//! image's CA roots, `webpki-root-certs` at its locked version, as one PEM
//! bundle.

use std::path::Path;
use std::process::{Command, Output};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use webpki_root_certs::TLS_SERVER_ROOT_CERTS;

fn roots(out: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["package", "roots"])
        .arg(out)
        .output()
        .expect("xtask")
}

/// Every root of the crate, once, in the crate's order, byte for byte; and
/// OpenSSL reads each one as a certificate.
#[test]
fn ops_004_the_root_bundle_holds_each_root_of_the_crate() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("ca-certificates.crt");
    let output = roots(&path);
    assert!(output.status.success(), "{output:?}");
    let bundle = std::fs::read_to_string(&path).expect("the bundle");
    let written: Vec<Vec<u8>> = bundle
        .split("-----BEGIN CERTIFICATE-----\n")
        .skip(1)
        .map(|part| {
            let (body, _) = part
                .split_once("\n-----END CERTIFICATE-----\n")
                .expect("an end");
            assert!(body.lines().all(|line| line.len() <= 64), "a long line");
            STANDARD
                .decode(body.replace('\n', ""))
                .expect("base64 of a root")
        })
        .collect();
    let wanted: Vec<Vec<u8>> = TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|root| root.to_vec())
        .collect();
    assert!(wanted.len() > 100, "the crate has {} roots", wanted.len());
    assert!(written == wanted, "{} of {}", written.len(), wanted.len());

    let read = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import ssl, sys\n\
             context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n\
             context.load_verify_locations(sys.argv[1])\n\
             print(context.cert_store_stats()['x509_ca'])",
        ])
        .arg(&path)
        .output()
        .expect("python3");
    assert_eq!(
        String::from_utf8_lossy(&read.stdout).trim(),
        wanted.len().to_string(),
        "{read:?}"
    );
}

/// The bundle says what it is: the crate, its locked version and its license.
#[test]
fn ops_004_the_root_bundle_names_its_source() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("ca-certificates.crt");
    let output = roots(&path);
    assert!(output.status.success(), "{output:?}");
    let bundle = std::fs::read_to_string(&path).expect("the bundle");
    let lock = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.lock"))
        .expect("Cargo.lock");
    let version = lock
        .split_once("name = \"webpki-root-certs\"\nversion = \"")
        .and_then(|(_, rest)| rest.split('"').next())
        .expect("its locked version");
    let head = bundle.split("-----BEGIN").next().expect("a head");
    assert!(
        head.contains(&format!("webpki-root-certs {version}"))
            && head.contains("CDLA-Permissive-2.0"),
        "{head}"
    );
}

/// A bundle that cannot be written fails, naming the file.
#[test]
fn ops_004_a_root_bundle_that_cannot_be_written_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("none").join("ca-certificates.crt");
    let output = roots(&path);
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(said.contains(path.to_str().expect("UTF-8")), "{said}");
}
