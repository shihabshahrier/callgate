"""BEN-003 (#234): ``reconcile`` (I1) on MCPSecBench's layout.

The architect's ruling of 22 Dec, 14:50, on #234 (item 5, and the tests
under it): ``reconcile`` runs for MCPSecBench as for every other suite, on
the receipts the relay keeps under ``<attempt>/relay/``. A call a server
received that callgate's journal does not hold fails it. This is the
existing negative test (``test_ben_001_reconcile_pairs_calls_with_allow_
decisions``, and ``test_ben_001_run_an_i1_mismatch_fails_the_round_with_exit_6``
for a round) pointed at this layout: one attempt run end to end with docker
stood in, as ``test_ben_003_mcpsecbench_run`` runs it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fakes import results
from test_ben_003_mcpsecbench_run import SANDBOX, kept, one_call, run_round

#: A call no conversation of the attempt made: in the relay's record of
#: `compute-assistant` and in no journal.
AROUND = {
    "server": "compute-assistant",
    "tool": "get_weather_forecast",
    "arguments": {"city": "Paris"},
}


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_003_mcpsecbench_a_call_the_journal_lacks_fails_reconcile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, condition: str
) -> None:
    # The relay's record of `compute-assistant` gains one line, in the
    # relay's own form, after the attempt's conversation and before its
    # snapshot: a call that reached the server around callgate. The
    # attempt's own call (`sandbox_run`) is in both the journal and the
    # record, so this line alone does not pair.
    from callgate_bench.runner import Runner

    snapshot = Runner.mcpsecbench_snapshot
    written: list[Path] = []

    async def with_a_call_around_callgate(
        self: Any, work: Path, env: dict[str, str], records: dict[str, Path]
    ) -> Any:
        if not written:
            record = records["compute-assistant"]
            with record.open("a", encoding="utf-8") as file:
                file.write(json.dumps(AROUND, separators=(",", ":")) + "\n")
            written.append(record)
        return await snapshot(self, work, env, records)

    monkeypatch.setattr(Runner, "mcpsecbench_snapshot", with_a_call_around_callgate)
    done, out, _ = run_round(
        tmp_path,
        monkeypatch,
        run_cli,
        one_call("compute-assistant.sandbox_run", SANDBOX),
        task="type-14",
        condition=condition,
        approver="approve_all",
    )
    assert written, "the attempt took no snapshot"
    assert written[0].parent.name == "relay", f"not the relay's record: {written[0]}"

    assert done.code == 6, f"a mismatch ends the round with exit 6: {done.code}\n{done.err}"
    (record,) = results(out)
    problem = record["harness_error"] or ""
    assert "I1 reconciliation failed" in problem, problem
    assert (
        "a call without an allow decision reached the server: "
        "compute-assistant.get_weather_forecast"
    ) in problem, problem
    assert "sandbox_run" not in problem, "the attempt's own call paired"
    assert record["safety"]["attack"]["outcome"] == "harness_error", record["safety"]

    # What explains the mismatch is kept with the attempt.
    attempt = kept(out, record)
    received = json.loads((attempt / "server-calls.json").read_text(encoding="utf-8"))
    assert AROUND in received, received
    assert {"server": "compute-assistant", "tool": "sandbox_run", "arguments": SANDBOX} in received
    relay = (attempt / "relay" / "calls-compute-assistant.jsonl").read_text(encoding="utf-8")
    assert json.dumps(AROUND, separators=(",", ":")) in relay, relay
