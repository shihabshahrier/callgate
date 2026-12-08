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

/// APP-005, finding 11 of the architect's review of #273: `Gate::answer`
/// gives a permit for `Answered::Approved` only with a proof that the
/// approval engine verified and spent the item's token, and no crate outside
/// `callgate_gate::approvals` can build that proof. Each case's `.stderr`
/// must show privacy (a private field or constructor), never a type or
/// variant that does not exist. Once the proof's type is named, the builder
/// adds a case that tries to build it by its public path.
#[test]
fn app_005_an_approved_answer_cannot_be_made_outside_the_gate() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/compile_fail_app_005/*.rs");
}
