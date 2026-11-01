//! GAT-001: a `Permit` can only come from `Gate::check` (compile-time check).
//! The expected compiler messages (`tests/compile_fail/*.stderr`) are created
//! with `TRYBUILD=overwrite` once the API exists, and reviewed like snapshots:
//! each must fail because of privacy or a missing trait, never because the
//! type does not exist.

#[test]
fn gat_001_permit_cannot_be_made_or_copied_outside_the_gate() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/compile_fail/*.rs");
}
