//! G7, Tier 0 latency (#119; overview.md, "Performance budgets"):
//! `execute_code` with a one-call script on a warm pool, against the same
//! call through passthrough, so `execute_code` minus `passthrough` is what
//! running it as a script adds. Budget: p50 under 50 ms (`cargo xtask
//! bench-check`).

use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::json;

mod support;

/// The one-call script.
const SCRIPT: &str = "svc.ping()\n";

fn tier0_latency(c: &mut Criterion) {
    let runtime = support::runtime();
    let fixture = support::fixture(&runtime, "process");
    let bench = &fixture.bench;
    // A warm pool, and `svc` listed.
    runtime
        .block_on(bench.execute_code(SCRIPT))
        .expect("the script runs");
    let passthrough_once = || async {
        let begun = Instant::now();
        bench
            .passthrough("svc", "ping", json!({}))
            .await
            .expect("the passthrough call");
        begun.elapsed()
    };
    let script_once = || async {
        let begun = Instant::now();
        bench.execute_code(SCRIPT).await.expect("the script runs");
        begun.elapsed()
    };

    let mut group = c.benchmark_group("tier0_latency");
    group.bench_function("passthrough", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += passthrough_once().await;
            }
            total
        });
    });
    group.bench_function("execute_code", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += script_once().await;
            }
            total
        });
    });
    group.finish();

    if let Some(dir) = support::samples_dir() {
        // A script takes milliseconds: a tenth of the gate's samples.
        let count = support::SAMPLES / 10;
        let mut passthrough = Vec::with_capacity(count);
        let mut scripts = Vec::with_capacity(count);
        runtime.block_on(async {
            for _ in 0..count {
                passthrough.push(passthrough_once().await);
                scripts.push(script_once().await);
            }
        });
        support::write_samples(&dir, "tier0_latency.passthrough", &passthrough);
        support::write_samples(&dir, "tier0_latency.execute_code", &scripts);
    }
    runtime
        .block_on(fixture.bench.close())
        .expect("the journal stored every record");
}

criterion_group!(benches, tier0_latency);
criterion_main!(benches);
