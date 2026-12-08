//! `callgate policy test`'s fixture file parsed near its 4 MiB bound (I1 in
//! the review of #276): every fixture and label keeps its place, which was
//! found by scanning the file before it, so a 4 MiB file took minutes. With
//! the line index it is linear: this times one parse.

use callgate::policy_test::{Fixtures, MAX_FIXTURES_BYTES};
use criterion::{Criterion, criterion_group, criterion_main};

/// A fixture file of about 4 MiB: fixtures of three labels each.
fn suite() -> String {
    let one = |n: usize| {
        format!(
            "[[fixture]]\nname = \"f{n}\"\ntool = \"svc.a\"\narguments = {{ path = \"notes/{n}.txt\" }}\n\
             labels = [\"read\", \"write\", \"pii\"]\n[fixture.expect]\nverdict = \"allow\"\n"
        )
    };
    let mut text = String::new();
    let mut n = 0;
    while text.len() + one(n).len() < MAX_FIXTURES_BYTES - 1024 {
        text.push_str(&one(n));
        n += 1;
    }
    text
}

fn parse(c: &mut Criterion) {
    let text = suite();
    let mut group = c.benchmark_group("policy_fixtures");
    group.sample_size(10);
    group.bench_function("parse_4mib", |b| {
        b.iter(|| Fixtures::parse("suite.toml", text.as_bytes()).expect("parses"));
    });
    group.finish();
}

criterion_group!(benches, parse);
criterion_main!(benches);
