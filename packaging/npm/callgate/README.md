# callgate

> **Pre-alpha.** This is version 0.0.1. It validates configuration files and nothing else yet. Do not use it to protect anything.

The npm launcher for the `callgate` command-line tool. [callgate](https://github.com/shihabshahrier/callgate) is a model-neutral MCP proxy. It gives agents code mode, and passes every tool call through one gate: default-deny policy, human approvals, a credential vault and an append-only journal.

```sh
npx callgate --version
npx callgate check             # validates ./callgate.toml
```

npm installs the native binary for your platform from one optional dependency:

| Platform | Package |
|---|---|
| macOS arm64 | `@shahriar-labs/callgate-darwin-arm64` |
| macOS x64 | `@shahriar-labs/callgate-darwin-x64` |
| Linux arm64 | `@shahriar-labs/callgate-linux-arm64` |
| Linux x64 | `@shahriar-labs/callgate-linux-x64` |

The Linux binaries are static, so they run on both glibc and musl systems. Windows comes after v0.1 ([#617](https://github.com/shihabshahrier/callgate/issues/617)).

`callgate check` exit status: `0` valid, `1` invalid or unreadable, `2` usage error.

## License

Apache-2.0.
