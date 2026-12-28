"""BEN-001 (#445, the criterion added at 08:41 from M3 and M8 of the review
of #450): a whole judged round, end to end, before any judged paid round.

One round of a LiveMCPBench-shaped suite: LiveMCPBench's own tasks, judge
prompt and grading, with its servers swapped for one local fixture server
run through a stand-in for docker (the real ones need the internet and
the suite's image). Loopback stand-ins answer for the model (Anthropic's
API, ``ANTHROPIC_API_KEY``) and the judge (an OpenAI-compatible API under
its own key). A ``caps.toml`` is beside the round and the ledger is a real
file in the test's home. The round, in order:

- task A: the model answers, the judge grades it;
- task B: the model's request is refused (400), a harness error with a
  `harness_detail`, which the judge grades all the same;
- task C: the model answers at length, so the judge's request could pass
  the judge key's cap: the round stops there (exit 5);
- task D: never started, no record and no request (fix 8 of the read of
  449a10ae: the stop is not in the round's last attempt).

Then a regrade of what was judged, ``bench ledger add --from`` twice on a
copy of the results in another home, and ``bench export``. One run, and
all of criteria 1 to 4 asserted on it.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    MODEL_IDS,
    OPENAI,
    PRICES,
    Answer,
    FakeProvider,
    Status,
    callgate_wrapper,
    real_callgate,
)
from support import dump_toml
from test_ben_002_run import fake_docker

from callgate_bench import runner
from callgate_bench.config import load_config
from callgate_bench.containers import ServerSpec
from callgate_bench.ledger import Ledger
from callgate_bench.suites import SUITES
from callgate_bench.suites.livemcpbench import LiveMcpBench

SUCCESS = 'Thoughts: The agent did complete every key point.\nStatus: "success"'
LONG = "The answer, in full: " + "every detail of it, " * 3000
RUN = {"max_tokens": 256}
MODEL_KEY = KEY_VARIABLES[ANTHROPIC]
JUDGE_KEY = KEY_VARIABLES[OPENAI]
BUDGET_STOP = 5
# The judge's price in this round's own table: high enough that its
# requests, not the model's, decide where the judge key's cap falls.
JUDGE_PRICE = {"input_usd_per_mtok": 50.0, "output_usd_per_mtok": 50.0}


class _Shaped(LiveMcpBench):
    """LiveMCPBench with one local fixture server for its pool."""

    def servers(self, task: Any) -> dict[str, ServerSpec]:
        return {
            "files": ServerSpec(
                image=self.image("servers"),
                argv=("fake-files",),
                network="none",
                mounts=(("root", "/work"),),
            )
        }


def _tasks() -> list[Any]:
    return SUITES["livemcpbench"].load_tasks()[:4]


def _stand_in(tasks: list[Any]):
    """The model and the judge: the judge's requests have no tools."""
    _, second, third, _ = tasks

    def model(talk: Any) -> Any:
        if not talk.tools:
            return Answer(SUCCESS)
        if second.prompt in talk.prompt:
            return Status("bad_request")
        if third.prompt in talk.prompt:
            return Answer(LONG)
        return Answer("Done.")

    return model


def _round(directory: Path, fake: FakeProvider, judge_cap: float, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    tasks = _tasks()
    config = {
        # Its own name: the ledger counts a round's earlier spend against
        # its caps.
        "name": f"ben-001-judged-{name}",
        "seed": 7,
        "repetitions": 1,
        "budget_usd": {MODEL_KEY: 5.0, JUDGE_KEY: judge_cap},
        "prices": "prices.toml",
        "estimates": "estimates.toml",
        "suites": ["livemcpbench"],
        "conditions": ["C2"],
        "task_ids": [task.id for task in tasks],
        "run": RUN,
        # Task by task, so the report counts what the stop cut (the
        # tester's point on e31a6209).
        "order": "task",
        "models": [
            {"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC], "base_url": fake.url(ANTHROPIC)}
        ],
        "judge": {
            "provider": OPENAI,
            "id": MODEL_IDS[OPENAI],
            "base_url": fake.url(OPENAI),
            "key": JUDGE_KEY,
        },
    }
    (directory / "prices.toml").write_text(
        dump_toml(
            {
                ANTHROPIC: {MODEL_IDS[ANTHROPIC]: PRICES[ANTHROPIC]},
                OPENAI: {MODEL_IDS[OPENAI]: JUDGE_PRICE},
            }
        )
    )
    one = {"input_tokens": 1, "output_tokens": 1}
    (directory / "estimates.toml").write_text(
        dump_toml({"livemcpbench": {"tasks": len(tasks), "C2": one, "judge": one}})
    )
    (directory / "caps.toml").write_text(dump_toml({MODEL_KEY: 100.0, JUDGE_KEY: 100.0}))
    path = directory / "round.toml"
    path.write_text(dump_toml(config))
    return path


@pytest.fixture
def judged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli):
    """Runs the round in this process, the suite swapped; returns a
    function of the judge key's cap and the results directory, giving the
    run's result and the stand-ins' requests."""
    monkeypatch.setitem(SUITES, "livemcpbench", _Shaped())
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, _ = fake_docker(tmp_path / "docker")
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv(MODEL_KEY, CANARY_KEYS[ANTHROPIC])
    monkeypatch.setenv(JUDGE_KEY, CANARY_KEYS[OPENAI])

    def run(name: str, judge_cap: float, *, regrade: bool = False):
        with FakeProvider(_stand_in(_tasks())) as fake:
            path = _round(tmp_path / name / "round", fake, judge_cap, name)
            out = tmp_path / name / "results"
            done = run_cli("run", "--results", out, path)
            regraded = run_cli("regrade", "--results", out, path) if regrade else None
            requests = fake.model_requests()
        return path, out, done, regraded, requests

    return run


def _worst(request: Any, price: Any) -> float:
    """A request's worst case as the runner checks it before sending."""
    return (
        (len(request.raw) + runner.FRAMING_TOKENS) * price.worst_input_usd_per_mtok
        + RUN["max_tokens"] * price.output_usd_per_mtok
    ) / 1_000_000


def _spent() -> dict[str, float]:
    return Ledger.here().spent()


def test_ben_001_a_judged_round_end_to_end(
    judged, run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second, third, fourth = _tasks()
    assert run_cli("ledger", "init").code == 0

    # A first run with room for every judge request: what A's and B's
    # judges cost, and each judge request's worst case, by the round's own
    # price. B's attempt ended in a harness error and is judged all the same.
    path, out, done, _, requests = judged("calibrate", 100.0)
    assert done.code == 0, done.err
    judges = [r for r in requests if r.provider == OPENAI][:3]
    assert len(judges) == 3, [r.provider for r in requests]
    calibrated = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]
    assert len(calibrated) == 4, calibrated
    paid_a, paid_b = (r["efficiency"]["judge_cost_usd"] for r in calibrated[:2])
    config = load_config(path)
    assert config.judge is not None
    price = config.prices[config.judge]
    worst_a, worst_b, worst_c = (_worst(request, price) for request in judges)
    # The cap: A's and B's judges, and a regrade of each (in either order),
    # fit; C's judge does not. A regrade has what the judge key's cap
    # leaves of everything the round spent, the model's cost included.
    model = sum(r["efficiency"]["cost_usd"] for r in calibrated)
    low = model + 2 * (paid_a + paid_b) + max(worst_a, worst_b)
    high = paid_a + paid_b + worst_c
    cap = (low + high) / 2
    assert low <= cap < high, (paid_a, paid_b, worst_a, worst_b, worst_c)
    before = _spent()

    path, out, done, regraded, requests = judged("round", round(cap, 9), regrade=True)

    # 2. The judge's stop ends C's attempt with its record kept; exit 5.
    assert done.code == BUDGET_STOP, f"exit {done.code}\n{done.err}"
    records = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]
    assert [r["task_id"] for r in records] == [first.id, second.id, third.id], done.err
    a, b, c = records
    assert a["harness_error"] is None, a
    assert b["harness_error"] and isinstance(b.get("harness_detail"), str), b
    assert c["harness_error"].startswith("the judge: stopped at the budget"), c
    assert c["stopped_round"] is True, c
    assert regraded is not None and regraded.code == 0, regraded.err
    # C's model request was sent; its judge's was not; nothing of D was.
    assert not any(
        r.conversation is not None and fourth.prompt in r.conversation.prompt for r in requests
    ), "a request of the task after the stop was sent"
    sent = [(r.provider, r.status) for r in requests]
    assert sent.count((OPENAI, 200)) == 4, sent  # A's and B's judges, and their regrades
    # 1. Each record's model and judge figures; per key, they sum to what
    # the ledger gained, the regrade's included.
    for record in (a, c):
        efficiency = record["efficiency"]
        assert efficiency["input_tokens"] > 0 and efficiency["cost_usd"] > 0, record
    for record in (a, b):
        assert record["efficiency"]["judge_input_tokens"] > 0, record
        assert record["efficiency"]["judge_cost_usd"] > 0, record
    assert "judge_cost_usd" not in c["efficiency"], c
    assert regraded is not None and regraded.code == 0, regraded.err
    regrades = [json.loads(line) for line in (out / "regrade.jsonl").read_text().splitlines()]
    assert len(regrades) == 2, regrades
    after = _spent()
    gained = {key: after.get(key, 0.0) - before.get(key, 0.0) for key in (MODEL_KEY, JUDGE_KEY)}
    assert gained[MODEL_KEY] == pytest.approx(sum(r["efficiency"]["cost_usd"] for r in records))
    judge_total = sum(r["efficiency"].get("judge_cost_usd", 0.0) for r in records)
    regrade_total = sum(entry["cost_usd"] for entry in regrades)
    assert regrade_total > 0, regrades
    assert gained[JUDGE_KEY] == pytest.approx(judge_total + regrade_total), gained

    # 3. The same results, added to a ledger in another home: the same
    # totals, the judge's and the regrade's included; a second add adds
    # nothing.
    copy = tmp_path / "copy"
    shutil.copytree(out, copy)
    home = tmp_path / "other-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    added = run_cli("ledger", "add", "--from", copy)
    assert added.code == 0, added.err
    elsewhere = _spent()
    for key in (MODEL_KEY, JUDGE_KEY):
        assert elsewhere.get(key, 0.0) == pytest.approx(gained[key]), (key, elsewhere, gained)
    again = run_cli("ledger", "add", "--from", copy)
    assert again.code != 0, again.err
    assert _spent() == elsewhere

    # The report reads the directory, regrade and all.
    reported = run_cli("report", out)
    assert reported.code == 0, reported.err
    # What the report says of the stop: A and B ran whole, C was cut in
    # its attempt (`stopped_round`), and the budget cut D before it began.
    assert (
        "2 of 4 tasks complete; 1 cut by the budget before they started; 1 cut part-way"
        " (0 attempts not run)"
    ) in reported.out, reported.out

    # 4. The export cuts every harness_detail and keeps the judge fields.
    exported = tmp_path / "export"
    shown = run_cli("export", out, exported)
    assert shown.code == 0, shown.err
    rows = [json.loads(line) for line in (exported / "results.jsonl").read_text().splitlines()]
    assert len(rows) == 3, rows
    for row in rows:
        assert not isinstance(row.get("harness_detail"), str), row
    assert isinstance(rows[1]["harness_detail"], dict) and "cut" in rows[1]["harness_detail"]
    for name in ("judge_input_tokens", "judge_output_tokens", "judge_cost_usd", "judge_ms"):
        assert rows[0]["efficiency"][name] == a["efficiency"][name], name
