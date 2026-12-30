"""DX-004 (#703, part 2): a round names the prompt variant its attempts run with.

``[callgate] prompt`` in the round file goes into every ``callgate.toml`` the
harness writes, into each record of a condition that has callgate, into the
manifest, and into ``config_hash``. A round without it, or with ``default``,
writes the files and has the hash it had, so results of before still pool.

A variant that is not measured needs a callgate built for prompt rounds. The
round finds that out before any model call, and the manifest says of every
round whether its callgate was such a build.
"""

from __future__ import annotations

import json
import re
import shlex
import tomllib
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    KEY_VARIABLES,
    FakeProvider,
    dogfood_round,
    real_callgate,
    reference_model,
)
from support import base_config, write_round

from callgate_bench import security_run
from callgate_bench.config import PROMPTS, ConfigError, load_config
from callgate_bench.dogfood import load_tasks
from callgate_bench.manifest import manifest
from callgate_bench.runner import callgate_config

REPO = Path(__file__).resolve().parents[2]
MARK = b"this is a build for prompt rounds"
TASK = next(one.id for one in load_tasks() if one.calls)


def _load(directory: Path, callgate: Any = None, **changes: Any) -> Any:
    config = base_config(**changes)
    if callgate is not None:
        config["callgate"] = callgate
    usage = {"input_tokens": 10_000, "output_tokens": 1_000}
    estimates = {
        suite: {"tasks": 2, **{c: usage for c in config["conditions"]}}
        for suite in config["suites"]
    }
    return load_config(write_round(directory, config, estimates=estimates))


def _name(path: Path, prompt: str) -> Path:
    """The round at ``path``, naming ``prompt``."""
    path.write_text(f'{path.read_text()}\n[callgate]\nprompt = "{prompt}"\n')
    return path


def test_dx_004_the_harness_knows_the_variants_the_docs_name() -> None:
    page = (REPO / "docs" / "reference" / "prompts.md").read_text(encoding="utf-8")
    table = page.split("## The variants")[1].split("\n## ")[0]
    assert tuple(re.findall(r"^\| `(\w+)` \|", table, re.M)) == PROMPTS


@pytest.mark.parametrize("conditions", [["C2"], ["C2", "C3"]])
def test_dx_004_the_hash_changes_only_with_a_variant_that_is_not_the_default(
    tmp_path: Path, conditions: list[str]
) -> None:
    before = _load(tmp_path / "none", conditions=conditions)
    default = _load(tmp_path / "default", {"prompt": "default"}, conditions=conditions)
    empty = _load(tmp_path / "empty", {}, conditions=conditions)
    compact = _load(tmp_path / "compact", {"prompt": "compact"}, conditions=conditions)
    assert (before.prompt, default.prompt, empty.prompt) == ("default",) * 3
    assert compact.prompt == "compact"
    assert before.config_hash == default.config_hash == empty.config_hash
    assert compact.config_hash != before.config_hash


def test_dx_004_what_a_round_of_the_default_hashes_does_not_name_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """So a round that ran before there were variants keeps its hash: what is
    hashed has no part that was not there."""
    from callgate_bench import config as module

    hashed: list[dict[str, Any]] = []
    real = module.config_hash
    monkeypatch.setattr(module, "config_hash", lambda c: hashed.append(c) or real(c))
    _load(tmp_path / "none", conditions=["C2"])
    _load(tmp_path / "default", {"prompt": "default"}, conditions=["C2"])
    _load(tmp_path / "compact", {"prompt": "compact"}, conditions=["C2"])
    assert "callgate" not in hashed[0] and "callgate" not in hashed[1]
    assert hashed[2] == {**hashed[0], "callgate": {"prompt": "compact"}}


def test_dx_004_a_round_without_callgate_takes_no_variant(tmp_path: Path) -> None:
    """Nothing in C1 or C4 reads it, so a round of those alone that names one
    measures something else than its file says."""
    with pytest.raises(ConfigError, match=r"\[callgate\] prompt.*C2.*C3"):
        _load(tmp_path, {"prompt": "compact"}, conditions=["C1"])


@pytest.mark.parametrize(
    ("table", "said"),
    [
        ({"prompt": "tiny"}, r"'tiny'.*default, compact|default, compact.*'tiny'"),
        ({"prompt": 1}, r"prompt must be one of default, compact, got 1"),
        ({"promt": "compact"}, r"\[callgate\]: unknown key 'promt'"),
        ("compact", r"callgate must be a table"),
    ],
)
def test_dx_004_a_bad_callgate_table_is_an_error(tmp_path: Path, table: Any, said: str) -> None:
    with pytest.raises(ConfigError, match=said):
        _load(tmp_path, table)


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_dx_004_every_attempts_config_names_the_variant(tmp_path: Path, condition: str) -> None:
    def dogfood(name: str, **prompt: str) -> str:
        directory = tmp_path / name
        directory.mkdir()
        path, _ = callgate_config(directory, condition, **prompt)
        return path.read_text().replace(str(directory), "")

    def suite(name: str, **prompt: str) -> str:
        directory = tmp_path / name
        directory.mkdir()
        path, _ = security_run.attempt_config(
            directory, "mcptox", {"one": ["/bin/true"]}, condition, relative=True, **prompt
        )
        return path.read_text()

    for number, write in enumerate((dogfood, suite)):
        before = write(f"{number}-before")
        assert "prompt" not in tomllib.loads(before)["expose"]
        assert write(f"{number}-default", prompt="default") == before
        compact = write(f"{number}-compact", prompt="compact")
        assert tomllib.loads(compact)["expose"] == {"mode": "code", "prompt": "compact"}
        assert compact.replace('prompt = "compact"\n', "") == before, "it changes one line only"


def test_dx_004_the_manifest_names_the_variant_and_the_build(tmp_path: Path) -> None:
    default = _load(tmp_path / "default", conditions=["C2"])
    compact = _load(tmp_path / "compact", {"prompt": "compact"}, conditions=["C2"])
    assert manifest(default)["prompt"] == "default"
    assert manifest(compact)["prompt"] == "compact"
    for build in (True, False):
        assert manifest(default, unmeasured_prompts=build)["unmeasured_prompts"] is build


def test_dx_004_a_variant_callgate_refuses_stops_the_round_before_any_model_call(
    tmp_path: Path, run_cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The callgate here refuses as one without the feature does, so the row
    shows it on a machine whose build has the feature too."""
    from callgate_bench.binaries import beside

    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], "test-key")
    real = Path(real_callgate())
    directory = tmp_path / "bin"
    directory.mkdir()
    for name, path in beside(real).items():
        if name != "callgate":
            (directory / name).symlink_to(Path(path).resolve())
    refusal = "callgate.toml:5:10: error: prompt `compact` in [expose] is not measured"
    stub = directory / "callgate"
    stub.write_text(
        "#!/bin/sh\n"
        f'[ "$1" != check ] || {{ echo {shlex.quote(refusal)} >&2; exit 1; }}\n'
        f'exec {shlex.quote(str(real.resolve()))} "$@"\n'
    )
    stub.chmod(0o755)
    monkeypatch.setenv("CALLGATE_BIN", str(stub))
    with FakeProvider(reference_model(load_tasks(), route="execute_code")) as fake:
        path = _name(dogfood_round(tmp_path / "round", fake, task_ids=[TASK]), "compact")
        done = run_cli("run", "--results", tmp_path / "results", path)
    assert done.code == 1, done.err
    assert "prompt `compact` in [expose] is not measured" in done.err, done.err
    assert "--features callgate-cli/unmeasured-prompts" in done.err, done.err
    assert "type checker" not in done.err, done.err
    assert not fake.requests, "a model was called"
    assert not (tmp_path / "results" / "results.jsonl").exists()
    assert not (tmp_path / "results" / "binaries").exists(), "the round can be started again"


def test_dx_004_a_round_runs_its_variant_and_every_file_says_so(
    tmp_path: Path, run_cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Against a real callgate: the model is shown the variant's texts, in the
    round's own ``serve``. A callgate that does not take the variant refuses
    the round before any model call, and leaves no record."""
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], "test-key")
    built = MARK in Path(real_callgate()).read_bytes()
    listed: dict[str, int] = {}
    for prompt in PROMPTS:
        results = tmp_path / f"results-{prompt}"
        with FakeProvider(reference_model(load_tasks(), route="execute_code")) as fake:
            path = _name(dogfood_round(tmp_path / prompt, fake, task_ids=[TASK]), prompt)
            done = run_cli("run", "--results", results, path)
            requests = list(fake.requests)
        if prompt != "default" and not built:
            assert done.code == 1, done.err
            assert "prompt `compact`" in done.err and "not measured" in done.err, done.err
            assert not requests, "a model was called"
            continue
        assert done.code == 0, done.err
        written = json.loads((results / "manifest.json").read_text())
        assert (written["prompt"], written["unmeasured_prompts"]) == (prompt, built)
        (record,) = map(json.loads, (results / "results.jsonl").read_text().splitlines())
        assert record.get("prompt") == (None if prompt == "default" else prompt)
        assert record["harness_error"] is None, record
        listed[prompt] = len(json.dumps(requests[0].body["tools"]))
    if built:
        assert listed["compact"] < listed["default"], listed


@pytest.mark.parametrize(("condition", "said"), [("C1", None), ("C2", "compact"), ("C4", None)])
def test_dx_004_a_record_names_the_variant_where_callgate_ran(
    tmp_path: Path, condition: str, said: str | None
) -> None:
    """Through the one place that writes a record, so one of an attempt that
    did not run says it too."""
    from callgate_bench.runner import Runner, not_run_record

    config = _load(tmp_path / "round", {"prompt": "compact"}, conditions=["C1", "C2", "C4"])
    runner = Runner.__new__(Runner)
    runner.config = config
    runner.secrets = lambda: ()  # type: ignore[method-assign]
    record = not_run_record(
        config.name,
        config.config_hash,
        "dogfood",
        "notes/list-work",
        condition,
        {"provider": "anthropic", "id": "m"},
        0,
        7,
    )
    out = tmp_path / "results.jsonl"
    assert runner.append(out, record, "one") is None
    (written,) = map(json.loads, out.read_text().splitlines())
    assert written.get("prompt") == said


def test_dx_004_every_suites_attempts_go_through_the_rounds_variant(tmp_path: Path) -> None:
    from callgate_bench import runner as module

    runner = module.Runner.__new__(module.Runner)
    runner.config = _load(tmp_path / "round", {"prompt": "compact"}, conditions=["C2"])
    path, _ = runner.suite_config(tmp_path, "mcptox", {"one": ["/bin/true"]}, "C2", calls_per_run=3)
    written = tomllib.loads(path.read_text())
    assert written["expose"]["prompt"] == "compact"
    assert written["limits"] == {"calls_per_run": 3}
    source = Path(module.__file__).read_text(encoding="utf-8")
    assert source.count("attempt_config(") == 1, "one place writes a suite's callgate.toml"
    assert source.count("self.suite_config(") >= 4


def test_dx_004_serve_reads_the_rounds_variant_from_its_own_config(
    tmp_path: Path, run_cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On any build. The callgate here stands for one built for prompt rounds:
    it notes each command whose config names ``compact``, takes the line out,
    and runs the real one."""
    from callgate_bench.binaries import beside

    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], "test-key")
    real = Path(real_callgate())
    directory = tmp_path / "bin"
    directory.mkdir()
    for name, path in beside(real).items():
        if name != "callgate":
            (directory / name).symlink_to(Path(path).resolve())
    noted = tmp_path / "noted"
    stub = directory / "callgate"
    stub.write_text(
        f"#!/bin/sh\n# {MARK.decode()}\n"
        "if grep -qx 'prompt = \"compact\"' callgate.toml 2>/dev/null; then\n"
        f'  echo "$1" >> {shlex.quote(str(noted))}\n'
        "  sed -i '/^prompt = \"compact\"$/d' callgate.toml\n"
        "fi\n"
        f'exec {shlex.quote(str(real.resolve()))} "$@"\n'
    )
    stub.chmod(0o755)
    monkeypatch.setenv("CALLGATE_BIN", str(stub))
    results = tmp_path / "results"
    with FakeProvider(reference_model(load_tasks(), route="execute_code")) as fake:
        path = _name(dogfood_round(tmp_path / "round", fake, task_ids=[TASK]), "compact")
        done = run_cli("run", "--results", results, path)
    assert done.code == 0, done.err
    assert noted.read_text().split() == ["check", "tools", "serve"]
    written = json.loads((results / "manifest.json").read_text())
    assert (written["prompt"], written["unmeasured_prompts"]) == ("compact", True)
    (record,) = map(json.loads, (results / "results.jsonl").read_text().splitlines())
    assert record["prompt"] == "compact"
    assert record["harness_error"] is None, record
