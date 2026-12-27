# callgate-cli

> **Pre-alpha.** This is version 0.0.1. It validates configuration files and nothing else yet. Do not use it to protect anything.

The `callgate` command-line tool. [callgate](https://github.com/shihabshahrier/callgate) is a model-neutral MCP proxy. It gives agents code mode, and passes every tool call through one gate: default-deny policy, human approvals, a credential vault and an append-only journal.

## Install

```sh
cargo install callgate-cli callgate-schema   # from source, both at the same version
uvx --from callgate-mcp callgate --version   # Python launcher (binary wheel)
npx callgate --version                       # npm launcher
```

## Use

```sh
callgate --version
callgate check                 # validates ./callgate.toml
callgate check path/to/callgate.toml
```

`callgate check` validates a `callgate.toml` strictly:
- Unknown keys are errors.
- Files are limited to 1 MiB.
- `include = [...]` is followed into included files.
- Each problem is reported as `<file>:<line>:<column>: error: ...`, with a hint.

It starts no servers, opens no connections and resolves no secrets.

Exit status: `0` valid, `1` invalid or unreadable, `2` usage error.

## License

Apache-2.0.
