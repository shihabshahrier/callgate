//! `callgate-typecheck`: the confined type checker `callgate serve` checks
//! scripts with before they run (EXE-005; the rulings on #228). It ships
//! with `callgate`, beside it and the worker, and is all
//! `callgate_typecheck`'s.

fn main() -> std::process::ExitCode {
    callgate_typecheck::main()
}
