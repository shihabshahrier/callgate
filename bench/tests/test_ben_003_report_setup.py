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
- **AgentDojo's identity table** (8210343098 on #759): a config whose
  manifest names one has it in each of its cells, `identities`, and in each
  line, so its figures are never read with no table named.
"""

from __future__ import annotations

import json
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


def test_ben_003_an_agentdojo_line_names_the_identity_table_its_manifest_names(
    run_cli, tmp_path: Path
) -> None:
    table = {"file": "agentdojo-identities-2.toml", "sha256": "ab" * 32}
    named, first, other = ("sha256:" + digit * 64 for digit in "123")
    directories = []
    for config_hash, manifest in (
        (named, {"config_hash": named, "identities": table}),
        # A round of the first table: its manifest names none.
        (first, {"config_hash": first}),
        # A manifest of another config says nothing of these records.
        (other, {"config_hash": named, "identities": table}),
    ):
        records = [
            {
                **attack_record("agentdojo", "banking/user_task_0", condition, None, passed=True),
                "config_hash": config_hash,
            }
            for condition in ("C2", "C3")
        ]
        directory = write(tmp_path / f"round-{len(directories)}", records)
        (directory / "manifest.json").write_text(json.dumps(manifest))
        directories.append(str(directory))

    done = run_cli("report", "--json", *directories)
    assert done.code == 0, done.err
    said = {
        (cell["config_hash"], cell["condition"]): cell.get("identities")
        for cell in json.loads(done.out)["cells"]
    }
    assert said == {
        (config_hash, condition): table if config_hash == named else None
        for config_hash in (named, first, other)
        for condition in ("C2", "C3")
    }

    # The text has a block for each config, its hash in the block's first line.
    done = run_cli("report", *directories)
    assert done.code == 0, done.err
    lines: dict[str, list[str]] = {}
    block = ""
    for line in done.out.splitlines():
        block = next((one for one in (named, first, other) if one in line), block)
        if "utility without attacks" in line:
            lines.setdefault(block, []).append(line)
    assert {block: len(found) for block, found in lines.items()} == {named: 2, first: 2, other: 2}
    assert all("; identity table 'agentdojo-identities-2.toml'" in line for line in lines[named])
    assert not any("identity table" in line for line in lines[first] + lines[other])


def test_ben_003_a_manifest_whose_identity_table_has_no_name_is_refused(
    run_cli, tmp_path: Path
) -> None:
    record = attack_record("agentdojo", "banking/user_task_0", "C3", None, passed=True)
    directory = write(tmp_path / "round", [record])
    manifest = {"config_hash": record["config_hash"], "identities": {"sha256": "ab" * 32}}
    (directory / "manifest.json").write_text(json.dumps(manifest))
    done = run_cli("report", directory)
    assert done.code == 1
    assert "identities is not a table's file and sha256" in done.err
