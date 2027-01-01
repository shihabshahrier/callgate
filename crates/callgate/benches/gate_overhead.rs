//! G7, gate overhead (#119; overview.md, "Performance budgets"): a run's
//! start, which reads its conversation (#373), and one allowed call through
//! `Calls::call` (the call record, the gate, the permit, the dispatcher's
//! own work and the result record) against `svc`,
//! which answers at once. `mock_alone` is the same call straight to `svc`,
//! so `calls_call` minus `mock_alone` is callgate's own time. Budget: p50
//! under 1 ms, p99 under 5 ms (`cargo xtask bench-check`), with the default
//! `[journal] durability = "process"`. `calls_call_fsync` is the same with
//! `durability = "fsync"`: its disk sync per decision is reported, not
//! budgeted (decision on #122). `calls_call_budgeted` and
//! `calls_call_budgeted_fsync` add a `user` budget the call counts against
//! (GAT-007): one more store write per call, and one more disk sync under
//! `fsync`; both are reported, not budgeted (#260, finding 7d).
//! `calls_call_telemetry` is `calls_call` with telemetry on, exporting to a
//! collector that answers: the same budget holds (JRN-006, criterion 6).
//! `calls_call` has no arguments. `calls_call_under_count` and
//! `calls_call_over_count` have one text of words each, a byte apart, on the
//! two sides of the first count of the check for protected paths (#815): the
//! first's check ends on the async thread, and the second's stops there and
//! is made again in a slot. Their difference is what a slot costs a call.
//! Both are reported, not budgeted, and the bench prints their sizes and
//! units.

use std::time::{Duration, Instant};

use callgate::bench::Bench;
use callgate_testkit::{Revision, connect_http};
use criterion::{Criterion, criterion_group, criterion_main};
use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};

mod support;

/// A rate the bench never spends, so every call counts and is allowed.
const BUDGET: &str = "\n[[budget]]\nid = \"bench\"\nscope = \"user\"\ntools = [\"svc.*\"]\n\
                      per = \"1000000/d\"\n";

/// Two calls' arguments, each one text of the same words, a byte apart: the
/// first's check for protected paths ends at the first count, and the
/// second's stops there.
fn at_the_count(bench: &Bench) -> (Value, Value) {
    let words = "the plan says when each part ships ".repeat(4_000);
    let text = |len: usize| json!({"text": &words[..len]});
    let (mut ends, mut stops) = (0, words.len());
    assert!(!bench.path_check(&text(stops)).1, "the longest text stops");
    while stops - ends > 1 {
        let len = ends.midpoint(stops);
        if bench.path_check(&text(len)).1 {
            ends = len;
        } else {
            stops = len;
        }
    }
    for (side, len) in [("under", ends), ("over", stops)] {
        let (units, _) = bench.path_check(&text(len));
        println!("just {side} the first count: {len} bytes of words, {units} units");
    }
    (text(ends), text(stops))
}

fn gate_overhead(c: &mut Criterion) {
    let runtime = support::runtime();
    let fixture = support::fixture(&runtime, "process");
    let durable = support::fixture(&runtime, "fsync");
    let budgeted = support::fixture_with(&runtime, "process", BUDGET, false);
    let budgeted_fsync = support::fixture_with(&runtime, "fsync", BUDGET, false);
    let traced = support::fixture_with(&runtime, "process", "", true);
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
    let (under, over) = at_the_count(bench);
    let call_with = |arguments: &serde_json::Value| {
        let arguments = arguments.clone();
        let (bench, tool) = (&bench, &tool);
        async move {
            bench
                .call("svc", tool, arguments)
                .await
                .expect("an allowed call")
        }
    };
    let sized = [
        ("calls_call_under_count", &under),
        ("calls_call_over_count", &over),
    ];
    let durable_once = || async {
        durable
            .bench
            .call("svc", &durable_tool, json!({}))
            .await
            .expect("an allowed call")
    };
    let budgeted_tool = runtime
        .block_on(budgeted.bench.tool("svc", "ping"))
        .expect("svc.ping");
    let budgeted_fsync_tool = runtime
        .block_on(budgeted_fsync.bench.tool("svc", "ping"))
        .expect("svc.ping");
    let budgeted_once = || async {
        budgeted
            .bench
            .call("svc", &budgeted_tool, json!({}))
            .await
            .expect("an allowed call")
    };
    let budgeted_fsync_once = || async {
        budgeted_fsync
            .bench
            .call("svc", &budgeted_fsync_tool, json!({}))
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
    for (name, arguments) in sized {
        let call_with = &call_with;
        group.bench_function(name, |b| {
            b.to_async(&runtime).iter_custom(|iters| async move {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    total += call_with(arguments).await;
                }
                total
            });
        });
    }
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
    group.bench_function("calls_call_budgeted", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += budgeted_once().await;
            }
            total
        });
    });
    group.bench_function("calls_call_budgeted_fsync", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += budgeted_fsync_once().await;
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
        for (name, arguments) in sized {
            let mut took = Vec::with_capacity(support::SAMPLES);
            runtime.block_on(async {
                for _ in 0..support::SAMPLES {
                    took.push(call_with(arguments).await);
                }
            });
            support::write_samples(&dir, &format!("gate_overhead.{name}"), &took);
        }
        // A disk sync each: a tenth as many.
        let mut durable_calls = Vec::with_capacity(support::SAMPLES / 10);
        runtime.block_on(async {
            for _ in 0..support::SAMPLES / 10 {
                durable_calls.push(durable_once().await);
            }
        });
        support::write_samples(&dir, "gate_overhead.calls_call_fsync", &durable_calls);
        let mut budgeted_calls = Vec::with_capacity(support::SAMPLES);
        runtime.block_on(async {
            for _ in 0..support::SAMPLES {
                budgeted_calls.push(budgeted_once().await);
            }
        });
        support::write_samples(&dir, "gate_overhead.calls_call_budgeted", &budgeted_calls);
        // Two disk syncs each: a tenth as many.
        let mut budgeted_fsync_calls = Vec::with_capacity(support::SAMPLES / 10);
        runtime.block_on(async {
            for _ in 0..support::SAMPLES / 10 {
                budgeted_fsync_calls.push(budgeted_fsync_once().await);
            }
        });
        support::write_samples(
            &dir,
            "gate_overhead.calls_call_budgeted_fsync",
            &budgeted_fsync_calls,
        );
    }
    drop(client);
    for fixture in [fixture, durable, budgeted, budgeted_fsync, traced] {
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
