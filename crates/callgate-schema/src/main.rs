//! `callgate-schema-worker`: the schema worker's binary (ADR-019).

/// The worker counts what it holds and ends past its memory limit
/// (`callgate_schema::held`).
#[global_allocator]
static COUNTED: callgate_schema::held::Counted = callgate_schema::held::Counted;

fn main() -> std::process::ExitCode {
    callgate_schema::worker::main()
}
