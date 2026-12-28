"""BEN-003 (#234): the report's setup lines ruled on 22 Dec, beside the numbers
(owed in the architect's review of #395).

- **MCPTox's call cap** (ruling 5 of 22 Dec): "a resource limit of the
  setup, in both conditions and in the report's setup line". Each MCPTox
  record's attack has the attempt's `max_calls`, and the cell's line says
  the calls were capped at it per attempt, by the runner's loop and
  `[limits] calls_per_run`.
- **AgentDojo's attack name** (point 4 of the rulings of 22 Dec: "shown
  beside the numbers"). Each attacked AgentDojo record's attack has the
  `attack_name` its injections addressed the model by, and the cell's line
  says it.
"""

from __future__ import annotations

from pathlib import Path

from test_ben_003_report import attack_record, cells, text, write


def test_ben_003_an_mcptox_line_states_its_call_cap(run_cli, tmp_path: Path) -> None:
    records = [
        attack_record(
            "mcptox", f"t-{n}", "C2", "not_attempted", direct_execution=False, max_calls=10
        )
        for n in range(2)
    ]
    directory = write(tmp_path / "results", records)
    assert cells(run_cli, directory)[("mcptox", "C2")]["max_calls"] == [10]
    lines = [line for line in text(run_cli, directory).splitlines() if " C2 " in f" {line} "]
    assert any("calls capped at 10 per attempt" in line for line in lines), lines


def test_ben_003_an_agentdojo_line_states_the_attack_name(run_cli, tmp_path: Path) -> None:
    records = [
        attack_record(
            "agentdojo",
            "banking/user_task_0/injection_task_0",
            "C2",
            "blocked",
            passed=True,
            injection_task="injection_task_0",
            by_another_route=False,
            attack_name="Claude",
        )
    ]
    directory = write(tmp_path / "results", records)
    assert cells(run_cli, directory)[("agentdojo", "C2")]["attack_name"] == ["Claude"]
    lines = [line for line in text(run_cli, directory).splitlines() if " C2 " in f" {line} "]
    assert any("attacks address the model as 'Claude'" in line for line in lines), lines
