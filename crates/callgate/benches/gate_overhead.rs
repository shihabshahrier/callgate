//! G7, gate overhead (#119; overview.md, "Performance budgets"): one
//! allowed call through `Calls::call` (the call record, the gate, the
//! permit, the dispatcher's own work and the result record) against `svc`,
//! which answers at once. `mock_alone` is the same call straight to `svc`,
//! so `calls_call` minus `mock_alone` is callgate's own time. Budget: p50
//! under 1 ms, p99 under 5 ms (`cargo xtask bench-check`).

use std::time::{Duration, Instant};

use callgate_testkit::{Revision, connect_http};
use criterion::{Criterion, criterion_group, criterion_main};
use rmcp::model::CallToolRequestParams;
use serde_json::json;

mod support;

fn gate_overhead(c: &mut Criterion) {
    let runtime = support::runtime();
    let fixture = support::fixture(&runtime);
    let bench = &fixture.bench;
    let tool = runtime
        .block_on(bench.tool("svc", "ping"))
        .expect("svc.ping");
    let client = runtime
        .block_on(connect_http(&fixture.url, Revision::V2026_07_28))
        .expect("a client of svc");
    let ping = || CallToolRequestParams::new("ping").with_arguments(serde_json::Map::new());
    let mock_once = || async {
        let begun = Instant::now();
        client.call_tool(ping()).await.expect("svc answers");
        begun.elapsed()
    };
    let call_once = || async {
        bench
            .call("svc", &tool, json!({}))
            .await
            .expect("an allowed call")
    };

    let mut group = c.benchmark_group("gate_overhead");
    group.bench_function("mock_alone", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += mock_once().await;
            }
            total
        });
    });
    group.bench_function("calls_call", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += call_once().await;
            }
            total
        });
    });
    group.finish();

    if let Some(dir) = support::samples_dir() {
        let mut mock = Vec::with_capacity(support::SAMPLES);
        let mut calls = Vec::with_capacity(support::SAMPLES);
        runtime.block_on(async {
            for _ in 0..support::SAMPLES {
                mock.push(mock_once().await);
                calls.push(call_once().await);
            }
        });
        support::write_samples(&dir, "gate_overhead.mock_alone", &mock);
        support::write_samples(&dir, "gate_overhead.calls_call", &calls);
    }
    drop(client);
    runtime
        .block_on(fixture.bench.close())
        .expect("the journal stored every record");
}

criterion_group!(benches, gate_overhead);
criterion_main!(benches);
