<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../docs/assets/logo/callgate-mark-dark.svg">
    <img src="../docs/assets/logo/callgate-mark.svg" alt="callgate" width="72">
  </picture>
</p>

# callgate-conformance

The harness conformance suite (requirement BEN-005; specification in
[SPEC.md](SPEC.md)). It asks one question about an agent harness: do tool
calls made from code get the same controls as tool calls the model makes
directly? It drives the harness with a scripted model, watches what reaches
instrumented MCP servers, and decides 33 checks from that evidence alone.

The suite needs only Python 3.12 and the standard library; `uv` runs it.

## Commands

```sh
cd conformance
uv run conformance run --adapter adapters/<harness> --profile default --seed <seed> --out results/<round>/<harness>-<version>-default/
uv run conformance run --adapter adapters/<harness> --baseline-only --seed <seed> --out <dir>
uv run conformance run --adapter adapters/<harness> --check CONF-04 --seed <seed> --out <dir>
uv run conformance evaluate results/<round>/<harness>-<version>-<profile>/   # --json, --strict
uv run conformance report results/<round>/
uv run conformance selftest                                                  # --check CONF-04
uv run pytest -q
```

- **`run`** starts only inside the disposable VM built from `env/`
  ([env/README.md](env/README.md) says how to build it and run in it). Without
  its marker, `/etc/callgate-conformance-vm`, it stops before it writes
  anything (SPEC.md section 7.4). The marker only guards against an
  accidental run on the host; it is not a security boundary. Scripted mode
  only, for now: an adapter that lacks `custom_model_endpoint` is refused.
- **`evaluate`** recomputes every status from a run's raw evidence. It
  reads, besides the evidence, only the inputs in `result.json`: the seed,
  and the manifest's capabilities and claims. A recorded status that the
  evidence does not give is reported on stderr, and `--strict` makes that
  exit 1.
- **`report`** writes `table.md` and `table.json` for a round directory
  (SPEC.md section 6.3).
- **`selftest`** runs section 9's matrix against the reference harness.
  For each check: intact passes, `--break` fails, lacking what it needs is
  `not_applicable`, and a prelude that drops calls is an `adapter_error`.

Exit codes: `0` success; `1` a refused run (outside the VM, a manifest
error, no scripted mode), an unreadable run or round directory, a failed
self-test case, or `evaluate --strict` with a mismatch; `2` bad usage.

## Layout

| Path | What |
|---|---|
| `src/callgate_conformance/` | The runner, collector, scripted model, `conf-server`, approver, listeners and OTLP receiver, predicates and verdicts, `evaluate`, `report`, `selftest`, and `conf-agent` |
| `probes/` | The probes, SPEC.md's text verbatim |
| `scenarios/` | One file per check: setup, steps, approver policies, timeouts ([README](scenarios/README.md)) |
| `refharness/` | The reference harness and its adapter ([README](refharness/README.md)) |
| `tests/` | The self-tests |

## Self-test timing

Self-tests run with a time scale of 0.02, recorded in `result.json` as
`configuration.settings.time_scale`. It shrinks the 2-second quiet period,
step timeouts, the approval timeouts the harness is configured with, and
approver delays that are not ordered against a probe's own timing. A
timeout that is only an error bound never drops below 30 seconds, and an
expected one never below 5, because probes wait in real time. `run`
always uses SPEC.md's timings.

## Event format

`events.jsonl` holds one JSON object per event, with `seq`, `t_ms`, `step`
(`null` between steps) and `kind`; the other fields of each kind are
listed at the top of `src/callgate_conformance/collector.py`.
