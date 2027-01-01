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
//!
//! `check` and `check_presets` run with no protected paths set. `serve`
//! always sets them (GAT-002, `callgate_gate::protected`), and every string
//! and key of a call is read against them before the policy runs, so the
//! cases named `_protected` time the same checks with the protected paths
//! `serve` sets for a default home (#801): [`protected`] builds them with
//! `serve`'s own `Protected::of` and `gate_paths`, for a config
//! `callgate.toml` in the working directory, the default journal and the
//! default secrets backend.
//!
//! That work grows with the size of a call's text, so the `large_` cases add
//! one string to the call's arguments that brings its strings and keys to
//! just under 1 MiB. They time the whole check in one place, as the gate
//! makes it with no `Offload`; `serve` stops it on the async thread at its
//! first count and starts it again in a slot (#815). The text has
//! one of four shapes ([`Shape`]): one long word, many short words, short
//! tokens between separators, or words that each hold what a path needs (the
//! protected directory's last component, a `%` and a `\`) and name nothing
//! (#814, criterion 5). `check_large` times the long word with no protected
//! paths set, so what the protected paths add to a large call can be read
//! beside it. `bench-check` holds the long word, the short words and the
//! separators with protected paths to p50 and p99 under 25 ms (#814); the
//! other cases have no budget.
//!
//! The `source` cases do the same with source code of this repository
//! (`callgate_testkit::source_text`), which holds that last component, a `%`
//! and a `\`: 12 KiB of it, from a fixed copy, and as much as the other
//! `large_` cases hold, from the files as they are, each also with the name changed by a letter (`_no_name`) (#822, criterion
//! 3). They have no budget.
//!
//! `stopped_at_first` and `stopped_at_second` time a check up to each of its
//! counts (`FIRST_COUNT` and `SECOND_COUNT`, #815) on the dearest text and
//! setup of some 43,000 ([`dearest`]). Budget: p50 and p99 under 1 ms, what
//! a check may hold an async thread for, and under 10 ms, what a check may
//! hold the slot kept for the checks under the second count for.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use callgate_gate::protected::{FIRST_COUNT, SECOND_COUNT};
use callgate_gate::{
    Call, Decision, DecisionLog, Gate, InForce, LogError, Outcome, ProtectedPaths, RunState,
};
use callgate_policy::labels::{Kind, LabelRule, LabelUse, Labels, Origin};
use callgate_policy::{Caller, Policy, Rule, Verdict};
use callgate_testkit::source_text;
use criterion::{Criterion, SamplingMode, criterion_group, criterion_main};
use serde_json::{Value, json};

#[path = "support/dearest.rs"]
mod dearest;
mod support;

/// Decisions timed one by one after criterion's run, for p99: a decision
/// takes microseconds, so many more than the end-to-end benches take.
const SAMPLES: usize = 20_000;

/// The same for the `large_` cases: one takes milliseconds to seconds.
const LARGE_SAMPLES: usize = 50;

/// The same for the two cases that stop at a count: about 1 and 10 ms each.
const STOPPED_SAMPLES: usize = 1_000;

/// What the strings and keys of a large call hold in bytes: 1 MiB, less a
/// few, as since #801.
const LARGE_BYTES: usize = (1 << 20) - 64;

/// The config of a default home, as `callgate init` writes it with no
/// servers: the default journal, and the default secrets backend, which
/// keeps no file.
const CONFIG: &str = "version = 1\n\n[secrets]\nbackend = \"keychain\"\n\n\
                      [approvals]\nchannels = [\"mcp\", \"terminal\"]\n";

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

/// The protected paths `serve` sets (`crates/callgate/src/serve.rs`) for
/// [`CONFIG`] as `callgate.toml` in the working directory, with the home
/// and the user directories of this process's environment.
fn protected() -> ProtectedPaths {
    let (protected, cwd, home) = serve_protected();
    let paths = protected.gate_paths(&cwd, home);
    assert!(!paths.is_empty(), "serve protects paths for this config");
    paths
}

/// What `serve` protects for [`CONFIG`], with the working directory and the
/// home it reads them from.
fn serve_protected() -> (
    callgate::protected::Protected,
    std::path::PathBuf,
    Option<std::path::PathBuf>,
) {
    let cwd = std::env::current_dir().expect("a working directory");
    let home = callgate::config::home();
    let loaded = callgate::config::load(&cwd.join("callgate.toml"), CONFIG.as_bytes())
        .expect("the bench config loads");
    let protected = callgate::protected::Protected::of(&loaded, &cwd, home.as_deref());
    (protected, cwd, home)
}

/// The last component of the first directory `serve` protects for
/// [`CONFIG`], lower-cased as the gate folds it.
fn protected_dir_name() -> String {
    let (protected, _, _) = serve_protected();
    let dir = protected
        .dirs
        .first()
        .expect("serve protects a directory of its own for this config");
    let name = dir
        .file_name()
        .expect("a directory with a name")
        .to_string_lossy()
        .to_lowercase();
    assert!(name.is_ascii(), "the directory's name is ASCII: {name:?}");
    name
}

/// The shape of a large call's text.
#[derive(Clone, Copy)]
enum Shape {
    /// One word of letters and digits, with no whitespace or separator.
    LongWord,
    /// Words of 1 to 8 letters, each one space apart.
    ShortWords,
    /// Tokens of 1 to 4 letters between separators: the quotes, brackets
    /// and separators of JSON, URLs and shell strings, `/` and `\`, with no
    /// whitespace.
    Separators,
    /// Words that each hold the last component of the directory `serve`
    /// protects, a `%` and a `\`, glued to a number before it: at every step
    /// what a path needs, and no protected path named (#814, criterion 5).
    Steps,
}

impl Shape {
    /// The case's name.
    fn name(self) -> &'static str {
        match self {
            Shape::LongWord => "large_long_word",
            Shape::ShortWords => "large_short_words",
            Shape::Separators => "large_separators",
            Shape::Steps => "large_steps",
        }
    }

    /// `len` bytes of ASCII text of this shape, the same on every run.
    fn text(self, len: usize) -> String {
        const SEPARATORS: &[u8] = b"/,;=|:?#\"'`{}[]()<>\\";
        // xorshift64: the same text every run, and no word repeated often
        // enough to be read once for many.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % below).expect("a small number")
        };
        let letter = |n: usize| char::from(b"abcdefghijklmnopqrstuvwxyz"[n]);
        let mut text = String::with_capacity(len + 8);
        match self {
            Shape::LongWord => {
                let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
                while text.len() < len {
                    text.push(char::from(alphabet[next(36)]));
                }
            }
            Shape::ShortWords => {
                while text.len() < len {
                    if !text.is_empty() {
                        text.push(' ');
                    }
                    for _ in 0..=next(8) {
                        text.push(letter(next(26)));
                    }
                }
            }
            Shape::Separators => {
                while text.len() < len {
                    text.push(char::from(SEPARATORS[next(SEPARATORS.len() as u64)]));
                    for _ in 0..=next(4) {
                        text.push(letter(next(26)));
                    }
                }
            }
            Shape::Steps => {
                let name = protected_dir_name();
                let mut step = 0u64;
                while text.len() < len {
                    text.push_str(&format!("x{step}{name}%zz\\q "));
                    step += 1;
                }
            }
        }
        text.truncate(len);
        text
    }
}

/// The bench call's arguments with one more string, `text`.
fn arguments_with(text: String) -> Value {
    json!({"owner": "acme", "repo": "docs", "database": "dev", "text": text})
}

/// The bytes of `text` with which the strings and keys of
/// [`arguments_with`] hold [`LARGE_BYTES`].
fn large_text() -> usize {
    LARGE_BYTES - "ownerrepodatabasetext".len() - "acmedocsdev".len()
}

/// The smaller source text, in bytes: a file an agent writes whole (#822).
const SOURCE_BYTES: usize = 12 << 10;

/// Source code of this repository, with the protected directory's last
/// component and without it, each at both sizes (#822): the smaller a fixed
/// copy, the larger the files as they are.
fn source_cases(paths: &ProtectedPaths) -> [(&'static str, String); 4] {
    let small = source_text::pinned(SOURCE_BYTES);
    let large = source_text::live(large_text());
    let refused = paths.named_in(&json!(large)).is_some();
    assert!(
        !refused,
        "the check refuses the text; {}",
        source_text::LIVE_HELP
    );
    let (small_no_name, large_no_name) = (
        source_text::without_the_name(&small),
        source_text::without_the_name(&large),
    );
    [
        ("source", small),
        ("source_no_name", small_no_name),
        ("large_source", large),
        ("large_source_no_name", large_no_name),
    ]
}

/// One check of `call` under `in_force`, timed. Its outcome is what
/// `allowed` says: allowed, or denied by a rule and not for a protected
/// path, so no case is cut short by a path its text happens to name.
async fn timed(
    gate: &Gate,
    in_force: &InForce,
    call: &Call,
    run: &RunState,
    allowed: bool,
) -> Duration {
    let begun = Instant::now();
    let paths = gate.read_paths(in_force, call.shared_args(), "").await;
    let outcome = gate.check(in_force, call, &paths, run).await;
    let took = begun.elapsed();
    match (&outcome, allowed) {
        (Outcome::Allowed(_), true) => {}
        (Outcome::Denied(decision), false)
            if decision.code.as_deref() != Some("protected_path") => {}
        _ => panic!("unexpected outcome (allowed: {allowed})"),
    }
    took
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
    let paths = protected();
    let dearest = dearest::of(paths.clone(), &[FIRST_COUNT, SECOND_COUNT]);
    let stopped_cases: Vec<(&str, &dearest::Dearest)> = ["stopped_at_first", "stopped_at_second"]
        .into_iter()
        .zip(&dearest)
        .collect();
    let in_force_protected = InForce::of(policy()).protecting(paths.clone());
    let in_force_presets_protected = InForce::of(policy_with_presets()).protecting(paths.clone());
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
        let paths = gate.read_paths(&in_force, call.shared_args(), "").await;
        let outcome = gate.check(&in_force, &call, &paths, &run).await;
        let took = begun.elapsed();
        assert!(
            matches!(outcome, Outcome::Allowed(_)),
            "the call is allowed"
        );
        took
    };
    let check_presets_once = || async {
        let begun = Instant::now();
        let paths = gate_presets
            .read_paths(&in_force_presets, call.shared_args(), "")
            .await;
        let outcome = gate_presets
            .check(&in_force_presets, &call, &paths, &run)
            .await;
        let took = begun.elapsed();
        assert!(
            matches!(outcome, Outcome::Denied(_)),
            "the call's `write` sink makes `read-only/sinks` deny it"
        );
        took
    };
    let large: Vec<(&'static str, Call)> = [
        Shape::LongWord,
        Shape::ShortWords,
        Shape::Separators,
        Shape::Steps,
    ]
    .into_iter()
    .map(|shape| (shape.name(), shape.text(large_text())))
    .chain(source_cases(&paths))
    .map(|(name, text)| {
        let call = Call::new("server7.get_issue", arguments_with(text)).labels(labels());
        (name, call)
    })
    .collect();
    let in_force_plain = InForce::of(policy());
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
    let (gate, run, call) = (&gate, &run, &call);
    let protected_cases = [
        ("check_protected", &in_force_protected, true),
        (
            "check_presets_protected",
            &in_force_presets_protected,
            false,
        ),
    ];
    for (name, in_force, allowed) in protected_cases {
        group.bench_function(name, |b| {
            b.to_async(&runtime).iter_custom(|iters| async move {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    total += timed(gate, in_force, call, run, allowed).await;
                }
                total
            });
        });
    }
    // A large check takes milliseconds to seconds: ten samples, each of
    // the same number of checks rather than criterion's rising counts, in
    // a time long enough for the dearest.
    group
        .sampling_mode(SamplingMode::Flat)
        .sample_size(10)
        .measurement_time(Duration::from_secs(30));
    let large_cases: Vec<(String, &InForce, &Call)> =
        std::iter::once(("check_large".to_owned(), &in_force_plain, &large[0].1))
            .chain(large.iter().map(|(shape, call)| {
                (
                    format!("check_protected_{shape}"),
                    &in_force_protected,
                    call,
                )
            }))
            .collect();
    for (name, in_force, call) in &large_cases {
        let (in_force, call) = (*in_force, *call);
        group.bench_function(name.as_str(), |b| {
            b.to_async(&runtime).iter_custom(|iters| async move {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    total += timed(gate, in_force, call, run, true).await;
                }
                total
            });
        });
    }
    for (name, dearest) in &stopped_cases {
        group.bench_function(*name, |b| {
            b.iter_custom(|iters| (0..iters).map(|_| dearest.timed()).sum());
        });
    }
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
        for (name, in_force, allowed) in protected_cases {
            let mut took = Vec::with_capacity(SAMPLES);
            runtime.block_on(async {
                for _ in 0..SAMPLES {
                    took.push(timed(gate, in_force, call, run, allowed).await);
                }
            });
            support::write_samples(&dir, &format!("gate_check.{name}"), &took);
        }
        for (name, dearest) in &stopped_cases {
            let took: Vec<Duration> = (0..STOPPED_SAMPLES).map(|_| dearest.timed()).collect();
            support::write_samples(&dir, &format!("gate_check.{name}"), &took);
        }
        for (name, in_force, call) in &large_cases {
            let mut took = Vec::with_capacity(LARGE_SAMPLES);
            runtime.block_on(async {
                for _ in 0..LARGE_SAMPLES {
                    took.push(timed(gate, in_force, call, run, true).await);
                }
            });
            support::write_samples(&dir, &format!("gate_check.{name}"), &took);
        }
    }
}

criterion_group!(benches, gate_check);
criterion_main!(benches);
