//! `callgate-worker`: the sandboxed worker process `callgate serve` runs
//! scripts in (runtime.md, "The worker"). It ships with `callgate`, beside
//! it, and is all `callgate_worker`'s (decision on #112).

fn main() -> std::process::ExitCode {
    callgate_worker::main()
}
