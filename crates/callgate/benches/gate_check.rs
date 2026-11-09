//! `Gate::check` with a 200-rule policy (overview.md, "Performance
//! budgets"; gate.md, design goal 5; GAT-003 criterion 11): one decision on
//! a call that carries its labels, against 200 rules that read its
//! arguments and labels, recorded to a log that keeps nothing, so only the
//! gate's own work is timed. `noop` times an empty future the same way, so
//! `check` minus `noop` is the gate's time. Budget: p99 under 100 µs
//! (`cargo xtask bench-check`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use callgate_gate::{Call, Decision, DecisionLog, Gate, LogError, Outcome, RunState};
use callgate_policy::labels::{Kind, LabelUse, Origin};
use callgate_policy::{Policy, Rule, Verdict};
use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::json;

mod support;

/// Decisions timed one by one after criterion's run, for p99: a decision
/// takes microseconds, so many more than the end-to-end benches take.
const SAMPLES: usize = 20_000;

/// A log that keeps nothing: the journal's own time is `gate_overhead`'s.
struct Discard;

#[async_trait]
impl DecisionLog for Discard {
    async fn record(&self, _decision: &Decision) -> Result<(), LogError> {
        Ok(())
    }
}

/// 200 rules. 180 are scoped to one server each and read arguments and
/// sinks; 20 apply to every tool and read sources, sinks and arguments, so
/// a call is checked against those 20 and its own server's rule.
fn policy() -> Policy {
    let scoped = (0..180).map(|i| {
        Rule::new(format!("s{i:03}"), Verdict::Allow)
            .tools([format!("server{i}.*")])
            .when(r#"args.owner == "acme" && tool.sinks.size() == 0"#)
    });
    let global = (0..20).map(|i| {
        let (verdict, when) = match i % 4 {
            0 => (
                Verdict::Deny,
                r#""destructive" in tool.sinks && args.database == "prod""#,
            ),
            1 => (
                Verdict::Ask,
                r#""untrusted" in tool.sources && "egress" in tool.sinks"#,
            ),
            2 => (
                Verdict::Allow,
                r#"!("private" in tool.sources) && args.repo.startsWith("docs")"#,
            ),
            _ => (
                Verdict::Deny,
                r#"args.owner.matches("^evil-") || "public" in tool.sinks"#,
            ),
        };
        Rule::new(format!("g{i:03}"), verdict).when(when)
    });
    Policy::new(scoped.chain(global).collect()).expect("the bench policy loads")
}

fn labels() -> Vec<LabelUse> {
    vec![
        LabelUse {
            label: "untrusted".to_owned(),
            kind: Kind::Source,
            from: Origin::Operator,
            entry: Some("server7.*".to_owned()),
        },
        LabelUse {
            label: "write".to_owned(),
            kind: Kind::Sink,
            from: Origin::When,
            entry: Some(r#"args.repo == "docs""#.to_owned()),
        },
    ]
}

fn gate_check(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let gate = Gate::new(policy(), Arc::new(Discard));
    let call = Call::new(
        "server7.get_issue",
        json!({"owner": "acme", "repo": "docs", "database": "dev"}),
    )
    .labels(labels());
    let run = RunState::new("run_bench").calls(3);
    let check_once = || async {
        let begun = Instant::now();
        let outcome = gate.check(&call, &run).await;
        let took = begun.elapsed();
        assert!(
            matches!(outcome, Outcome::Allowed(_)),
            "the call is allowed"
        );
        took
    };
    let noop_once = || async {
        let begun = Instant::now();
        std::hint::black_box(());
        begun.elapsed()
    };

    let mut group = c.benchmark_group("gate_check");
    group.bench_function("noop", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += noop_once().await;
            }
            total
        });
    });
    group.bench_function("check", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += check_once().await;
            }
            total
        });
    });
    group.finish();

    if let Some(dir) = support::samples_dir() {
        let mut checks = Vec::with_capacity(SAMPLES);
        runtime.block_on(async {
            for _ in 0..SAMPLES {
                checks.push(check_once().await);
            }
        });
        support::write_samples(&dir, "gate_check.check", &checks);
    }
}

criterion_group!(benches, gate_check);
criterion_main!(benches);
