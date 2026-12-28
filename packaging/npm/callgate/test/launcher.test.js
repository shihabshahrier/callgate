// Tests for the npm launcher (bin/callgate.js): it finds the platform package,
// runs its binary with the same arguments and passes on the exit code and the
// signal. Run with `node --test packaging/npm/callgate/test/launcher.test.js` (Unix;
// Node 22 and later do not take a directory here).
"use strict";

const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const LAUNCHER = path.join(__dirname, "..", "bin", "callgate.js");
const PLATFORM = `${process.platform}-${process.arch}`;

/** A fake install: node_modules/callgate (the launcher) and, unless
 *  `binary` is null, the platform package with `binary` as its executable. */
function install(binary) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "callgate-launcher-"));
  const launcherDir = path.join(root, "node_modules", "callgate", "bin");
  fs.mkdirSync(launcherDir, { recursive: true });
  fs.copyFileSync(LAUNCHER, path.join(launcherDir, "callgate.js"));
  if (binary !== null) {
    const binDir = path.join(root, "node_modules", "@shahriar-labs", `callgate-${PLATFORM}`, "bin");
    fs.mkdirSync(binDir, { recursive: true });
    const exe = path.join(binDir, "callgate");
    fs.writeFileSync(exe, binary, { mode: 0o755 });
  }
  return path.join(launcherDir, "callgate.js");
}

function run(launcher, args = [], extraNodeArgs = []) {
  return spawnSync(process.execPath, [...extraNodeArgs, launcher, ...args], { encoding: "utf8" });
}

const unix = process.platform !== "win32";

test("passes arguments through and returns the binary's exit code", { skip: !unix }, () => {
  const launcher = install('#!/bin/sh\nprintf "%s|" "$@"\nexit 7\n');

  const result = run(launcher, ["check", "my config.toml", "--flag"]);

  assert.strictEqual(result.stdout, "check|my config.toml|--flag|");
  assert.strictEqual(result.status, 7);
});

test("exit code 0 stays 0", { skip: !unix }, () => {
  const launcher = install("#!/bin/sh\nexit 0\n");

  assert.strictEqual(run(launcher, ["--version"]).status, 0);
});

test("a signal that kills the binary kills the launcher with the same signal", { skip: !unix }, () => {
  const launcher = install("#!/bin/sh\nkill -TERM $$\nsleep 5\n");

  const result = run(launcher);

  assert.strictEqual(result.signal, "SIGTERM", `status ${result.status}, stderr ${result.stderr}`);
});

test("a missing platform package is an error that says what to do", { skip: !unix }, () => {
  const launcher = install(null);

  const result = run(launcher, ["--version"]);

  assert.strictEqual(result.status, 1);
  assert.match(result.stderr, new RegExp(`@shahriar-labs/callgate-${PLATFORM}`));
  assert.match(result.stderr, /cargo install callgate-cli callgate-schema,/);
  assert.match(result.stderr, /uvx --from callgate-mcp callgate\./);
});

test("an unsupported platform names the supported ones", { skip: !unix }, () => {
  const launcher = install(null);
  const override = path.join(path.dirname(launcher), "pretend-ia32.js");
  fs.writeFileSync(override, 'Object.defineProperty(process, "arch", { value: "ia32" });\n');

  const result = run(launcher, ["--version"], ["--require", override]);

  assert.strictEqual(result.status, 1);
  assert.match(result.stderr, /no prebuilt binary for [a-z0-9]+-ia32/);
  assert.match(result.stderr, /linux-x64/);
});

test("Windows is not supported yet, said in one line that names the supported platforms", { skip: !unix }, () => {
  const launcher = install(null);
  const override = path.join(path.dirname(launcher), "pretend-windows.js");
  fs.writeFileSync(
    override,
    'Object.defineProperty(process, "platform", { value: "win32" });\n' +
      'Object.defineProperty(process, "arch", { value: "x64" });\n',
  );

  const result = run(launcher, ["--version"], ["--require", override]);

  assert.strictEqual(result.status, 1);
  assert.strictEqual(result.stdout, "");
  assert.match(result.stderr, /^callgate: [^\n]*win32-x64[^\n]*\n$/);
  assert.match(result.stderr, /not supported yet/);
  const supported = result.stderr.split("supported: ")[1];
  assert.strictEqual(supported, "darwin-arm64, darwin-x64, linux-arm64, linux-x64.\n");
});

test("a binary that cannot be started is an error, not a crash", { skip: !unix }, () => {
  const launcher = install("not an executable format\n");
  const exe = path.join(path.dirname(launcher), "..", "..", "@shahriar-labs", `callgate-${PLATFORM}`, "bin", "callgate");
  fs.chmodSync(exe, 0o644); // not executable

  const result = run(launcher, ["--version"]);

  assert.strictEqual(result.status, 1);
  assert.match(result.stderr, /callgate: cannot run/);
});
