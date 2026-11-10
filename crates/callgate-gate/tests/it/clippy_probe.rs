//! GAT-003 criterion 11 (ruling 3 on #207; finding 3 of the review of
//! #240): the `clippy.toml` of each crate that decides calls refuses every
//! way to read a clock, do I/O, read the environment, start a process or a
//! thread, or draw randomness. A list of names is easy to get wrong (a path
//! clippy does not resolve is silently nothing), so this puts each banned
//! call into a scratch crate with the crate's `clippy.toml` and expects
//! clippy to flag every one.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

/// The crates whose code decides calls.
const CRATES: [&str; 2] = ["callgate-policy", "callgate-gate"];

/// One banned use per line, each in a function of its own.
const PROBES: &[&str] = &[
    "pub fn p_system_now() { let _ = std::time::SystemTime::now(); }",
    "pub fn p_system_elapsed(t: std::time::SystemTime) { let _ = t.elapsed(); }",
    "pub fn p_instant_now() { let _ = std::time::Instant::now(); }",
    "pub fn p_instant_elapsed(t: std::time::Instant) { let _ = t.elapsed(); }",
    "pub fn p_read() { let _ = std::fs::read(\"x\"); }",
    "pub fn p_read_to_string() { let _ = std::fs::read_to_string(\"x\"); }",
    "pub fn p_read_dir() { let _ = std::fs::read_dir(\"x\"); }",
    "pub fn p_write() { let _ = std::fs::write(\"x\", b\"\"); }",
    "pub fn p_copy() { let _ = std::fs::copy(\"x\", \"y\"); }",
    "pub fn p_remove_file() { let _ = std::fs::remove_file(\"x\"); }",
    "pub fn p_create_dir_all() { let _ = std::fs::create_dir_all(\"x\"); }",
    "pub fn p_canonicalize() { let _ = std::fs::canonicalize(\"x\"); }",
    "pub fn p_metadata() { let _ = std::fs::metadata(\"x\"); }",
    "pub fn p_path_exists(p: &std::path::Path) { let _ = p.exists(); }",
    "pub fn p_path_read_dir(p: &std::path::Path) { let _ = p.read_dir(); }",
    "pub fn p_path_metadata(p: &std::path::Path) { let _ = p.metadata(); }",
    "pub fn p_path_canonicalize(p: &std::path::Path) { let _ = p.canonicalize(); }",
    "pub fn p_args() { let _ = std::env::args(); }",
    "pub fn p_args_os() { let _ = std::env::args_os(); }",
    "pub fn p_current_exe() { let _ = std::env::current_exe(); }",
    "pub fn p_current_dir() { let _ = std::env::current_dir(); }",
    "pub fn p_home_dir() { let _ = std::env::home_dir(); }",
    "pub fn p_temp_dir() { let _ = std::env::temp_dir(); }",
    "pub fn p_var() { let _ = std::env::var(\"x\"); }",
    "pub fn p_var_os() { let _ = std::env::var_os(\"x\"); }",
    "pub fn p_vars() { let _ = std::env::vars(); }",
    "pub fn p_vars_os() { let _ = std::env::vars_os(); }",
    "pub fn p_to_socket_addrs() { let _ = std::net::ToSocketAddrs::to_socket_addrs(\"a:1\"); }",
    "pub fn p_stdin() { let _ = std::io::stdin(); }",
    "pub fn p_stdout() { let _ = std::io::stdout(); }",
    "pub fn p_stderr() { let _ = std::io::stderr(); }",
    "pub fn p_sleep() { std::thread::sleep(std::time::Duration::ZERO); }",
    "pub fn p_spawn() { let _ = std::thread::spawn(|| ()); }",
    "pub fn p_random_state() { let _ = std::collections::hash_map::RandomState::new(); }",
    "pub fn p_file(_: Option<std::fs::File>) {}",
    "pub fn p_open_options(_: Option<std::fs::OpenOptions>) {}",
    "pub fn p_tcp_stream(_: Option<std::net::TcpStream>) {}",
    "pub fn p_tcp_listener(_: Option<std::net::TcpListener>) {}",
    "pub fn p_udp_socket(_: Option<std::net::UdpSocket>) {}",
    "pub fn p_command(_: Option<std::process::Command>) {}",
];

fn crate_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .join(name)
}

/// The lines (from 1) clippy flags with `disallowed_methods` or
/// `disallowed_types` in a scratch crate holding [`PROBES`] after `header`,
/// under `clippy_toml`.
fn flagged_lines(clippy_toml: &str, header: &[&str]) -> BTreeSet<usize> {
    let dir = tempfile::tempdir().expect("a scratch directory");
    let root = dir.path();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("Cargo.toml");
    std::fs::write(root.join("clippy.toml"), clippy_toml).expect("clippy.toml");
    std::fs::create_dir(root.join("src")).expect("src/");
    let mut source: Vec<&str> = header.to_vec();
    source.extend(PROBES);
    std::fs::write(root.join("src/lib.rs"), source.join("\n") + "\n").expect("lib.rs");

    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "clippy",
            "--quiet",
            "--message-format=json",
            "--manifest-path",
        ])
        .arg(root.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env_remove("CLIPPY_CONF_DIR")
        .env_remove("RUSTFLAGS")
        .output()
        .expect("cargo clippy runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = BTreeSet::new();
    for message in stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
    {
        let message = &message["message"];
        let code = message["code"]["code"].as_str().unwrap_or_default();
        if !matches!(
            code,
            "clippy::disallowed_methods" | "clippy::disallowed_types"
        ) {
            continue;
        }
        for span in message["spans"].as_array().into_iter().flatten() {
            if span["is_primary"] == true
                && let Some(line) = span["line_start"].as_u64()
            {
                lines.insert(usize::try_from(line).expect("a line number"));
            }
        }
    }
    assert!(
        output.status.success(),
        "cargo clippy failed on the probe crate:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    lines
}

#[test]
fn gat_003_clippy_refuses_every_clock_io_and_environment_call() {
    let header = ["#![allow(unused, deprecated)]"];
    for name in CRATES {
        let clippy_toml = std::fs::read_to_string(crate_dir(name).join("clippy.toml"))
            .unwrap_or_else(|e| panic!("{name}'s clippy.toml: {e}"));
        let flagged = flagged_lines(&clippy_toml, &header);
        let missed: Vec<&str> = PROBES
            .iter()
            .enumerate()
            .filter(|(index, _)| !flagged.contains(&(header.len() + index + 1)))
            .map(|(_, probe)| *probe)
            .collect();
        assert!(
            missed.is_empty(),
            "{name}'s clippy.toml lets these through:\n{}",
            missed.join("\n")
        );
    }
}
