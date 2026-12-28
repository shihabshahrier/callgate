# callgate

> **Pre-alpha.** This is version 0.0.1. It contains the configuration check and the MCP front end, with code mode's meta-tools (scripts arrive with the executor) and passthrough mode, every call through the gate and the journal. Do not use it to protect anything.

The library behind [callgate](https://github.com/shihabshahrier/callgate). callgate is a model-neutral MCP proxy. It gives agents code mode, and passes every tool call through one gate: default-deny policy, human approvals, a credential vault and an append-only journal.

Version 0.0.1 exposes `callgate::config`, the strict `callgate.toml` validation that `callgate check` runs:

```rust
use std::path::Path;

let bytes = callgate::config::read_config(Path::new("callgate.toml"))?;
match callgate::config::check(Path::new("callgate.toml"), &bytes) {
    Ok(summary) => println!("{} servers, {} rules", summary.servers, summary.rules),
    Err(problems) => {
        for p in problems {
            eprintln!("{:?} {:?}: {}", p.file, p.position, p.message);
        }
    }
}
```

The command-line tool is the [`callgate-cli`](https://crates.io/crates/callgate-cli) crate, installed with its schema worker's crate, [`callgate-schema`](https://crates.io/crates/callgate-schema), at the same version (`cargo install callgate-cli callgate-schema`).

## License

Apache-2.0.
