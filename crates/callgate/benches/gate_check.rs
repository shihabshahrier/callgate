//! `Gate::check` with a 200-rule policy (overview.md, "Performance
//! budgets"; gate.md, design goal 5; GAT-003 criterion 11): one decision on
//! a call that carries its labels, against 200 rules that all apply to its
//! tool and read its arguments, 120 of them its labels too, recorded to a
//! log that keeps
//! nothing, so only the gate's own work is timed. `noop` times an empty
//! future the same way, so `check` minus `noop` is the gate's time. Budget:
//! p99 under 100 µs (`cargo xtask bench-check`).
//!
//! `labels` times what the host does before the gate decides, a call's
//! labels resolved (`Resolved::uses`) from 100 operator entries and 10
//! `when` entries for its tool. Budget (proposed on #240): p99 under 50 µs.
//!
//! `check_presets` times the same call against the same 200 rules with all
//! four built-in presets loaded too (GAT-006 criterion 9). Its `write` sink
//! makes `read-only/sinks` deny it, and every rule still runs, since a
//! decision lists every matching rule. Budget: p99 under 100 µs.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use callgate_gate::{Call, Decision, DecisionLog, Gate, InForce, LogError, Outcome, RunState};
use callgate_policy::labels::{Kind, LabelRule, LabelUse, Labels, Origin};
use callgate_policy::{Caller, Policy, Rule, Verdict};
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

/// 200 rules that all apply to the tool, the worst case (the review of
/// #240, finding 2, and fix 5 of its re-review): every condition runs. 80
/// of them (40%) read only arguments, so no label test can decide them;
/// the other 120 read arguments and labels, as written policies do, and
/// label tests decide 40 of those. 60 of the 120 read run taint too
/// (GAT-004 criterion 12, #208), and the run has read untrusted and finance
/// data. None of the deny or ask rules holds for the call, so it is allowed.
fn policy() -> Policy {
    Policy::new(policy_rules()).expect("the bench policy loads")
}

/// [`policy`]'s 200 rules.
fn policy_rules() -> Vec<Rule> {
    let rules = (0..200).map(|i| {
        let (verdict, when) = match i % 10 {
            0 => (
                Verdict::Allow,
                r#"args.owner == "acme" && "write" in tool.sinks"#,
            ),
            1 => (
                Verdict::Deny,
                r#"run.seen("private") && "destructive" in tool.sinks && args.database == "prod""#,
            ),
            2 => (
                Verdict::Ask,
                r#"run.seen("untrusted") && "egress" in tool.sinks"#,
            ),
            3 => (
                Verdict::Allow,
                r#"!run.seen("private") && !("private" in tool.sources) && args.repo.startsWith("docs")"#,
            ),
            4 => (
                Verdict::Deny,
                r#"args.owner.matches("^evil-") || "public" in tool.sinks"#,
            ),
            5 => (
                Verdict::Deny,
                r#""write" in tool.sinks && args.database in ["prod", "staging"]"#,
            ),
            // Arguments only.
            6 => (
                Verdict::Deny,
                r#"args.repo in ["secrets", "infra", "billing"]"#,
            ),
            7 => (
                Verdict::Ask,
                r#"args.database == "prod" || args.owner.startsWith("ext-")"#,
            ),
            8 => (
                Verdict::Allow,
                r#"args.owner == "acme" && args.repo.matches("^[a-z][a-z0-9-]*$")"#,
            ),
            _ => (Verdict::Deny, "has(args.force) && args.force == true"),
        };
        Rule::new(format!("r{i:03}"), verdict).when(when)
    });
    rules.collect()
}

/// The 200 rules of [`policy`] with the four presets' rules (GAT-006), as
/// `callgate_policy::presets::rules` gives them.
fn policy_with_presets() -> Policy {
    let mut rules = policy_rules();
    for name in ["read-only", "ask-on-write", "no-trifecta", "strict"] {
        for source in callgate_policy::presets::rules(name).expect("a built-in preset") {
            let mut rule = Rule::new(source.id.to_string(), source.verdict)
                .tools(source.tools.iter().map(ToString::to_string));
            if let Some(when) = &source.when {
                rule = rule.when(when.to_string());
            }
            if let Some(reason) = &source.reason {
                rule = rule.reason(reason.to_string());
            }
            rules.push(rule);
        }
    }
    Policy::new(rules).expect("the bench policy with presets loads")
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

/// 100 operator entries, one per server, and 10 `when` entries for the
/// call's server, none of which holds for its arguments.
fn label_entries() -> Labels {
    let operator = (0..100).map(|i| LabelRule::new([format!("server{i}.*")], ["untrusted"]));
    let conditional = (0..10).map(|i| {
        LabelRule::new(["server7.*"], ["private"]).when(format!(r#"args.repo == "secret{i}""#))
    });
    Labels::new(operator.chain(conditional).collect()).expect("the bench labels load")
}

fn gate_check(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let in_force = InForce::of(policy());
    let gate = Gate::new(Arc::new(Discard));
    let in_force_presets = InForce::of(policy_with_presets());
    let gate_presets = Gate::new(Arc::new(Discard));
    let call = Call::new(
        "server7.get_issue",
        json!({"owner": "acme", "repo": "docs", "database": "dev"}),
    )
    .labels(labels());
    let run = RunState::new("run_bench")
        .calls(3)
        .taint(["untrusted", "finance"]);
    let check_once = || async {
        let begun = Instant::now();
        let outcome = gate.check(&in_force, &call, &run).await;
        let took = begun.elapsed();
        assert!(
            matches!(outcome, Outcome::Allowed(_)),
            "the call is allowed"
        );
        took
    };
    let check_presets_once = || async {
        let begun = Instant::now();
        let outcome = gate_presets.check(&in_force_presets, &call, &run).await;
        let took = begun.elapsed();
        assert!(
            matches!(outcome, Outcome::Denied(_)),
            "the call's `write` sink makes `read-only/sinks` deny it"
        );
        took
    };
    let entries = label_entries();
    let arguments = json!({"owner": "acme", "repo": "docs", "database": "dev"});
    let labels_once = || {
        let begun = Instant::now();
        let uses = entries
            .resolve("server7.get_issue", false, None)
            .uses(&arguments, Caller::Direct);
        let took = begun.elapsed();
        std::hint::black_box(uses);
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
    group.bench_function("check_presets", |b| {
        b.to_async(&runtime).iter_custom(|iters| async move {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                total += check_presets_once().await;
            }
            total
        });
    });
    group.bench_function("labels", |b| {
        b.iter_custom(|iters| (0..iters).map(|_| labels_once()).sum());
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
        let mut with_presets = Vec::with_capacity(SAMPLES);
        runtime.block_on(async {
            for _ in 0..SAMPLES {
                with_presets.push(check_presets_once().await);
            }
        });
        support::write_samples(&dir, "gate_check.check_presets", &with_presets);
        let resolved: Vec<Duration> = (0..SAMPLES).map(|_| labels_once()).collect();
        support::write_samples(&dir, "gate_check.labels", &resolved);
    }
}

criterion_group!(benches, gate_check);
criterion_main!(benches);
