//! G7, gate overhead (#119; overview.md, "Performance budgets"): one
//! allowed call through `Calls::call` (the call record, the gate, the
//! permit, the dispatcher's own work and the result record) against `svc`,
//! which answers at once. `mock_alone` is the same call straight to `svc`,
//! so `calls_call` minus `mock_alone` is callgate's own time. Budget: p50
//! under 1 ms, p99 under 5 ms (`cargo xtask bench-check`), with the default
//! `[journal] durability = "process"`. `calls_call_fsync` is the same with
//! `durability = "fsync"`: its disk sync per decision is reported, not
//! budgeted (decision on #122). `calls_call_telemetry` is `calls_call`
//! with telemetry on, exporting to a collector that answers: the same
//! budget holds (JRN-006, criterion 6).

use std::time::{Duration, Instant};

use callgate_testkit::{Revision, connect_http};
use criterion::{Criterion, criterion_group, criterion_main};
use rmcp::model::CallToolRequestParams;
use serde_json::json;

mod support;

fn gate_overhead(c: &mut Criterion) {
    let runtime = support::runtime();
    let fixture = support::fixture(&runtime, "process");
    let durable = support::fixture(&runtime, "fsync");
    let traced = support::fixture_with(&runtime, "process", true);
    let bench = &fixture.bench;
    let tool = runtime
        .block_on(bench.tool("svc", "ping"))
        .expect("svc.ping");
    let durable_tool = runtime
        .block_on(durable.bench.tool("svc", "ping"))
        .expect("svc.ping");
    let traced_tool = runtime
        .block_on(traced.bench.tool("svc", "ping"))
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
    let durable_once = || async {
        durable
            .bench
            .call("svc", &durable_tool, json!({}))
            .await
            .expect("an allowed call")
    };
    let traced_once = || async {
        traced
            .bench
            .call("svc", &traced_tool, json!({}))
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
    group.bench_function("calls_call_telemetry", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += traced_once().await;
            }
            total
        });
    });
    group.bench_function("calls_call_fsync", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += durable_once().await;
            }
            total
        });
    });
    group.finish();

    if let Some(dir) = support::samples_dir() {
        let mut mock = Vec::with_capacity(support::SAMPLES);
        let mut calls = Vec::with_capacity(support::SAMPLES);
        let mut traced_calls = Vec::with_capacity(support::SAMPLES);
        runtime.block_on(async {
            for _ in 0..support::SAMPLES {
                mock.push(mock_once().await);
                calls.push(call_once().await);
                traced_calls.push(traced_once().await);
            }
        });
        support::write_samples(&dir, "gate_overhead.mock_alone", &mock);
        support::write_samples(&dir, "gate_overhead.calls_call", &calls);
        support::write_samples(&dir, "gate_overhead.calls_call_telemetry", &traced_calls);
        // A disk sync each: a tenth as many.
        let mut durable_calls = Vec::with_capacity(support::SAMPLES / 10);
        runtime.block_on(async {
            for _ in 0..support::SAMPLES / 10 {
                durable_calls.push(durable_once().await);
            }
        });
        support::write_samples(&dir, "gate_overhead.calls_call_fsync", &durable_calls);
    }
    drop(client);
    for fixture in [fixture, durable, traced] {
        let collector = fixture.collector;
        runtime
            .block_on(fixture.bench.close())
            .expect("the journal stored every record");
        // Closing sends what is queued: telemetry was on.
        if let Some(collector) = collector {
            assert!(
                collector.export_count() > 0,
                "no span reached the collector"
            );
        }
    }
}

criterion_group!(benches, gate_overhead);
criterion_main!(benches);
