# EXE-005 type-check spike (#228, step 1)

Scratch code for the spike the architect ruled on #228 (2026-11-24). Not
part of the workspace and not for merging; the findings are on #228.

- `src/main.rs`: reads `{"scripts": [...], "modules": {"server": ["tool"]}}`
  on stdin and runs `monty-type-checking` 1.5.0 over each script, with
  module stubs for each server (`X` and `tools.X`), a `tools` package stub
  that imports each server (`from . import X as X`), `callgate`, and a bound
  stubs file that re-exports them (`import X as X`). One JSON line per
  script, then a summary line.
  - `--confine`: the worker's Landlock and seccomp confinement
    (`callgate-worker/src/confine.rs`), plus `clone` with `CLONE_THREAD`;
    `SPIKE_NOCLONE=1` drops that, which is the worker's profile exactly.
  - `--fresh`: a new checker per script instead of one reused checker.
  - `SPIKE_STACK_MB=N`: the checking thread's stack (default 8).
  - `SPIKE_SHOW=N`: print the diagnostics of the first N scripts.
- `extract_corpus.py <repo> <exe-005 test file>`: the corpus (criterion 5,
  ruling of 2026-11-10): Python scripts in the Phase 1 end-to-end suite
  (`crates/callgate-cli/tests/it/*.rs`) and in the tester's EXE-005 tests.
  The bench dogfood tasks hold prompts, not scripts. Fragments that are not
  Python were then dropped with `ast.parse`; `corpus.json` is the result
  (101 scripts).
- `gen_stress.py`: long chains, for the stack and time findings.

```sh
cargo build --release
./target/release/typecheck-spike < corpus.json | tail -1
./target/release/typecheck-spike --confine < corpus.json | tail -1
python3 gen_stress.py . && ./target/release/typecheck-spike < chain3000.json
```

`salsa`, `salsa-macros` and `salsa-macro-rules` must stay at 0.28.2:
`monty-type-checking` 1.5.0 does not build against 0.28.5 or 0.28.6.
