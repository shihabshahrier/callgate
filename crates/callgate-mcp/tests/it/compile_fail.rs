//! GAT-001: a permit is consumed by the call it allows (overview.md, "The
//! central invariant": moved, not cloned), so it cannot be used twice.

#[test]
fn gat_001_a_permit_cannot_be_used_twice() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/compile_fail/permit_reuse.rs");
}
