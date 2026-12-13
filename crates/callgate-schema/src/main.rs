//! `callgate-schema-worker`: the schema worker's binary (ADR-019).

fn main() -> std::process::ExitCode {
    callgate_schema::worker::main()
}
