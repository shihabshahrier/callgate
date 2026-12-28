//! What both G7 benches share (#119): a downstream server in this process
//! (`svc`, whose `ping` answers `pong` at once, over Streamable HTTP on
//! loopback), callgate's calls opened on it as `serve` opens them, with the
//! journal in a temporary directory, and the per-call samples that
//! `cargo xtask bench-check` reads for p99. With telemetry on, spans go to
//! a collector in this process that answers every export (JRN-006,
//! criterion 6).

// Each bench uses part of this module.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use callgate::bench::Bench;
use callgate_testkit::otlp::Collector;
use callgate_testkit::{HttpServer, MockServer, MockTool, Response};
use serde_json::json;

/// Calls timed one by one after criterion's run, for p99 (criterion
/// reports no percentiles).
pub const SAMPLES: usize = 2000;

/// The bench's world. Fields drop in order: callgate, then its server and
/// its collector.
pub struct Fixture {
    pub bench: Bench,
    pub url: String,
    /// The collector spans go to, with telemetry on.
    pub collector: Option<Collector>,
    _http: HttpServer,
    _dir: tempfile::TempDir,
}

/// The runtime the benches drive callgate on.
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

/// `svc` and callgate in front of it, on `runtime`, the journal as durable
/// as `durability` (`process` or `fsync`).
pub fn fixture(runtime: &tokio::runtime::Runtime, durability: &str) -> Fixture {
    fixture_with(runtime, durability, "", false)
}

/// [`fixture`], with `extra` appended to the config (a `[[budget]]`, say),
/// and exporting spans to a collector of its own when `traced`
/// (`[telemetry] otlp_endpoint`).
pub fn fixture_with(
    runtime: &tokio::runtime::Runtime,
    durability: &str,
    extra: &str,
    traced: bool,
) -> Fixture {
    let mock = MockServer::builder("svc")
        .tool(
            MockTool::new("ping")
                .input_schema(json!({"type": "object", "properties": {}}))
                .respond(Response::text("pong")),
        )
        .build();
    let http = runtime
        .block_on(mock.serve_http())
        .expect("svc on loopback");
    let collector = traced.then(|| runtime.block_on(Collector::discarding()));
    let telemetry = collector.as_ref().map_or(String::new(), |collector| {
        format!(
            "\n[telemetry]\notlp_endpoint = {:?}\n",
            collector.endpoint()
        )
    });
    let dir = tempfile::tempdir().expect("a directory");
    let journal = dir.path().join("journal.db");
    let config = format!(
        "version = 1\n\n[journal]\nstore = {store:?}\ndurability = {durability:?}\n\n\
         [server.svc]\nurl = {url:?}\n\n\
         [[rule]]\nid      = \"svc\"\ntools   = [\"svc.ping\"]\nverdict = \"allow\"\n{extra}{telemetry}",
        store = format!("sqlite:{}", journal.display()),
        url = http.url(),
    );
    let path = dir.path().join("callgate.toml");
    std::fs::write(&path, &config).expect("write the config");
    let load = || {
        callgate::config::load(&path, config.as_bytes())
            .unwrap_or_else(|problems| panic!("the bench config: {problems:?}"))
    };
    // `svc`'s tools, pinned as `callgate init` pins them (CON-004): with no
    // lock, every tool is new, and quarantined until accepted.
    let first = runtime.block_on(callgate::tools::first_lock(load()));
    assert!(
        first.failed.is_empty(),
        "svc did not list: {:?}",
        first.failed
    );
    std::fs::write(
        dir.path().join(callgate::lock::LOCK_FILE),
        first.lock.text(),
    )
    .expect("write the lock");
    let loaded = load();
    let typecheck = typecheck();
    let bench = runtime
        .block_on(Bench::open(
            loaded,
            worker(),
            schema_worker(),
            typecheck.clone(),
        ))
        .expect("callgate's calls");
    // A bench whose checker does not answer would time its scripts
    // unchecked: it stops here instead (#661).
    if let Err(why) = runtime.block_on(bench.type_check_runs()) {
        panic!(
            "the type checker {} does not run: {why}",
            typecheck.display()
        );
    }
    Fixture {
        bench,
        url: http.url().to_owned(),
        collector,
        _http: http,
        _dir: dir,
    }
}

/// `callgate-worker`: `CALLGATE_WORKER`, or the one built next to the bench
/// (`cargo build --release -p callgate-cli --bin callgate-worker`;
/// `bench-check` builds it).
pub fn worker() -> PathBuf {
    if let Some(path) = std::env::var_os("CALLGATE_WORKER") {
        return PathBuf::from(path);
    }
    let exe = std::env::current_exe().expect("the bench executable");
    exe.ancestors()
        .skip(1)
        .take(2)
        .map(|dir| dir.join(format!("callgate-worker{}", std::env::consts::EXE_SUFFIX)))
        .find(|path| path.is_file())
        .expect(
            "callgate-worker is built: cargo build --release -p callgate-cli --bin callgate-worker",
        )
}

/// The `callgate-schema-worker` binary (#347): `CALLGATE_SCHEMA_WORKER` if
/// set, else the one built beside this bench.
pub fn schema_worker() -> PathBuf {
    if let Some(path) = std::env::var_os("CALLGATE_SCHEMA_WORKER") {
        return PathBuf::from(path);
    }
    let exe = std::env::current_exe().expect("the bench executable");
    exe.ancestors()
        .skip(1)
        .take(2)
        .map(|dir| {
            dir.join(format!(
                "callgate-schema-worker{}",
                std::env::consts::EXE_SUFFIX
            ))
        })
        .find(|path| path.is_file())
        .expect(
            "callgate-schema-worker is built: cargo build --release -p callgate-schema --bin \
             callgate-schema-worker",
        )
}

/// The `callgate-typecheck` binary (EXE-005): `CALLGATE_TYPECHECK` if set,
/// else the one built beside this bench. Every `execute_code` row checks its
/// script with it, as `serve` does (#661).
pub fn typecheck() -> PathBuf {
    if let Some(path) = std::env::var_os("CALLGATE_TYPECHECK") {
        return PathBuf::from(path);
    }
    let exe = std::env::current_exe().expect("the bench executable");
    exe.ancestors()
        .skip(1)
        .take(2)
        .map(|dir| {
            dir.join(format!(
                "callgate-typecheck{}",
                std::env::consts::EXE_SUFFIX
            ))
        })
        .find(|path| path.is_file())
        .expect(
            "callgate-typecheck is built: cargo build --release -p callgate-cli --bin \
             callgate-typecheck",
        )
}

/// Where `bench-check` wants per-call samples (`CALLGATE_BENCH_OUT`), if it
/// does.
pub fn samples_dir() -> Option<PathBuf> {
    std::env::var_os("CALLGATE_BENCH_OUT").map(PathBuf::from)
}

/// Writes `samples` as `<dir>/<name>.samples`, one duration in nanoseconds
/// per line.
pub fn write_samples(dir: &Path, name: &str, samples: &[Duration]) {
    std::fs::create_dir_all(dir).expect("the samples directory");
    let text: String = samples
        .iter()
        .map(|sample| format!("{}\n", sample.as_nanos()))
        .collect();
    std::fs::write(dir.join(format!("{name}.samples")), text).expect("write the samples");
}
