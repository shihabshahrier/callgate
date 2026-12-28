#!/usr/bin/env node
// Launcher for the native `callgate` binary. npm installs only the platform
// package that matches this machine (its `os` and `cpu` fields), as one of the
// optional dependencies; this script finds it and runs the binary in it.
"use strict";

const { spawnSync } = require("node:child_process");

const SUPPORTED = ["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64"];
const platform = `${process.platform}-${process.arch}`;
const pkg = `@shahriar-labs/callgate-${platform}`;

if (!SUPPORTED.includes(platform)) {
  console.error(`callgate: there is no prebuilt binary for ${platform}, which is not supported yet; supported: ${SUPPORTED.join(", ")}.`);
  process.exit(1);
}

let binary;
try {
  binary = require.resolve(`${pkg}/bin/callgate`);
} catch {
  console.error(`callgate: the package ${pkg} is not installed (were optional dependencies skipped?). Other ways to install: cargo install callgate-cli callgate-schema, uvx --from callgate-mcp callgate.`);
  process.exit(1);
}

const result = spawnSync(binary, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  console.error(`callgate: cannot run ${binary}: ${result.error.message}`);
  process.exit(1);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 1);
