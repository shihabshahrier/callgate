#!/usr/bin/env bash
# Builds callgate-schema-worker (#347, ADR-019) and stages it where maturin's
# `data` directory (`[tool.maturin] data` in crates/callgate-cli/pyproject.toml)
# puts it in the wheel: `<name>.data/scripts/`, installed beside `callgate` and
# `callgate-worker`. The wheel is a maturin `bin` wheel of callgate-cli, which
# can only carry that crate's own binaries, and callgate-cli must not link
# jsonschema (`cargo xtask schema-deps`), so the schema worker is built apart.
#
# Usage: stage-schema-worker.sh [<rust target triple>]
set -euo pipefail
target="${1:-}"
args=(build --release --locked -p callgate-schema --bin callgate-schema-worker)
dir=target/release
if [ -n "$target" ]; then
  args+=(--target "$target")
  dir="target/$target/release"
fi
cargo "${args[@]}"
exe=callgate-schema-worker
if [ -f "$dir/$exe.exe" ]; then exe="$exe.exe"; fi
mkdir -p crates/callgate-cli/wheel-data/scripts
cp "$dir/$exe" crates/callgate-cli/wheel-data/scripts/
echo "staged $dir/$exe"
