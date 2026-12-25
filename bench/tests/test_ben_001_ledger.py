"""BEN-001: a stop across rounds, from a ledger of what each key has spent
(#12, the architect's ruling of 2026-12-23 22:31, points 1 to 4).

The owner's budget is a total per key (200 USD on the Anthropic key, 6 on
OpenRouter), not a figure per round. So:

1. The totals live in the repository, in ``bench/rounds/caps.toml``, keyed by
   the key's variable name.
2. The ledger is ``~/.config/callgate-bench/spent.jsonl``, directory 0700,
   file 0600: one line per response, with the time, the round, the key's
   variable name (never the key, nor a prefix of it), the model and the cost,
   written before the next request is sent. A line that does not parse is an
   error, not skipped.
3. A missing ledger is not zero spent: a paid run with no ledger refuses
   (exit 3) and says how to make one, ``bench ledger init`` (empty) or
   ``bench ledger add --from DIR`` (one line per record of that results
   directory, refused if its round is in the ledger already).
   ``bench ledger show`` prints what each key has spent and has left.
4. The stop counts the worst case of the request it is about to send: spent
   plus the request's input at its price plus ``max_tokens`` at the output
   price must not pass the key's total, nor the round's cap. The dry run
   refuses (exit 3) when the round's estimate for a key passes what the
   ledger leaves.

Choices in these tests that the ruling leaves open (a ``test-change:``
commit may move them):

- A round's totals are read from ``caps.toml`` beside its round file, which
  for the committed rounds is ``bench/rounds/caps.toml``; the tests set small
  totals that way.
- A ledger line is a JSON object with ``time``, ``round``, ``key``, ``model``
  (``provider/id``) and ``cost_usd``; the tests write such lines to set what
  was spent.
- ``bench ledger show`` prints each key's variable name with its spent and
  left amounts, in dollars to the cent.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    MODEL_IDS,
    FakeProvider,
    callgate_wrapper,
    real_callgate,
    reference_model,
    results,
    run_bench,
    usage,
)
from support import ESTIMATES, base_config, dump_toml, write_round

BENCH = Path(__file__).resolve().parent.parent
KEY = KEY_VARIABLES[ANTHROPIC]
MODEL = f"{ANTHROPIC}/{MODEL_IDS[ANTHROPIC]}"
PRICE = {"input_usd_per_mtok": 1.0, "output_usd_per_mtok": 1.0}


def ledger_path(home: Path) -> Path:
    return home / ".config" / "callgate-bench" / "spent.jsonl"


def ledger_lines(home: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in ledger_path(home).read_text().splitlines() if line]


def write_ledger(home: Path, spent: float, round_name: str = "earlier-round") -> None:
    """A ledger of one line: ``spent`` USD on the Anthropic key."""
    path = ledger_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    line = {
        "time": "2026-12-23T21:39:27Z",
        "round": round_name,
        "key": KEY,
        "model": MODEL,
        "cost_usd": spent,
    }
    path.write_text(json.dumps(line) + "\n")
    path.chmod(0o600)


def home() -> Path:
    return Path(os.environ["HOME"])


def other_home(path: Path) -> dict[str, str]:
    """The environment of a run whose home, and so ledger, is ``path``."""
    path.mkdir(parents=True, exist_ok=True)
    return {"HOME": str(path), "XDG_CONFIG_HOME": str(path / ".config")}


def _line_count(path: Path) -> int:
    """How many lines the ledger at ``path`` has; -1 when there is none."""
    if not path.exists():
        return -1
    return len([line for line in path.read_text().splitlines() if line])


def _response_cost(request) -> float:
    input_tokens, output_tokens = usage(request)
    return (
        input_tokens * PRICE["input_usd_per_mtok"] + output_tokens * PRICE["output_usd_per_mtok"]
    ) / 1_000_000


def paid_round(
    directory: Path,
    name: str,
    *,
    total: float,
    cap: float = 1000.0,
    max_tokens: int = 100,
    env: dict[str, str] | None = None,
):
    """A real dogfood round of 3 single-call tasks in C2 on the Anthropic
    key, through the real callgate against the fake provider; its key's
    total is ``total`` (``caps.toml`` beside the round) and its own cap
    ``cap``. The run's result, its results directory, the model's requests,
    and how many lines the run's ledger had as each request arrived."""
    from callgate_bench.dogfood import load_tasks

    chosen = [t for t in load_tasks() if t.kind == "single"][:3]
    wrapper, _ = callgate_wrapper(directory / "bin", real_callgate())
    ledger = ledger_path(Path((env or {}).get("HOME", home())))
    seen: list[int] = []
    model = reference_model(chosen)

    def watching(conversation):
        seen.append(_line_count(ledger))
        return model(conversation)

    with FakeProvider(watching) as fake:
        rounds = directory / "round"
        rounds.mkdir(parents=True)
        config = {
            "name": name,
            "seed": 7,
            "repetitions": 1,
            "budget_usd": cap,
            "prices": "prices.toml",
            "estimates": "estimates.toml",
            "suites": ["dogfood"],
            "conditions": ["C2"],
            "task_ids": [t.id for t in chosen],
            "models": [
                {"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC], "base_url": fake.url(ANTHROPIC)}
            ],
            "run": {"max_tokens": max_tokens},
        }
        (rounds / "prices.toml").write_text(dump_toml({ANTHROPIC: {MODEL_IDS[ANTHROPIC]: PRICE}}))
        estimates = {
            "dogfood": {"tasks": len(load_tasks()), "C2": {"input_tokens": 1, "output_tokens": 1}}
        }
        (rounds / "estimates.toml").write_text(dump_toml(estimates))
        (rounds / "caps.toml").write_text(dump_toml({KEY: total}))
        (rounds / "round.toml").write_text(dump_toml(config))
        out = directory / "results"
        environment = {"CALLGATE_BIN": str(wrapper), KEY: CANARY_KEYS[ANTHROPIC], **(env or {})}
        done = run_bench("run", "--results", out, rounds / "round.toml", env=environment)
        requests = fake.model_requests()
    return done, out, requests, seen


# ---- 1. the totals ------------------------------------------------------------------------


def test_ben_001_the_owners_totals_are_in_the_repository() -> None:
    totals = tomllib.loads((BENCH / "rounds" / "caps.toml").read_text())
    assert totals == {"ANTHROPIC_API_KEY": 200, "OPENROUTER_API_KEY": 6}, totals


# ---- 3. no ledger, init, add, show --------------------------------------------------------


def test_ben_001_a_paid_run_with_no_ledger_refuses_and_says_how_to_make_one(
    tmp_path: Path,
) -> None:
    assert not ledger_path(home()).exists()
    done, _, requests, _ = paid_round(tmp_path, "no-ledger", total=100.0)
    assert done.code == 3, f"exit {done.code}\n{done.err}"
    assert "bench ledger init" in done.err, done.err
    assert "bench ledger add --from" in done.err, done.err
    assert requests == [], "the model was asked with no ledger"
    assert not ledger_path(home()).exists(), "the refusal made a ledger"


def test_ben_001_ledger_init_makes_an_empty_private_ledger() -> None:
    made = run_bench("ledger", "init")
    assert made.code == 0, made.err
    path = ledger_path(home())
    assert path.read_text() == ""
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    again = run_bench("ledger", "init")
    assert again.code != 0, "init replaced a ledger that exists"


def test_ben_001_a_run_writes_one_ledger_line_per_response_and_no_key(tmp_path: Path) -> None:
    assert run_bench("ledger", "init").code == 0
    done, out, requests, seen = paid_round(tmp_path, "written", total=100.0)
    assert done.code == 0, f"exit {done.code}\n{done.err}"
    answered = [r for r in requests if r.status == 200]
    assert len(answered) == len(requests), "the fake refused a request"
    # Attempts run one at a time: each response's line was in the ledger
    # before the next request was sent.
    assert seen == list(range(len(requests))), seen
    lines = ledger_lines(home())
    assert len(lines) == len(answered) > 0, (len(lines), len(answered))
    for line in lines:
        assert line["round"] == "written", line
        assert line["key"] == KEY, line
        assert line["model"] == MODEL, line
        assert isinstance(line["time"], str) and line["time"], line
    spent = sum(line["cost_usd"] for line in lines)
    assert abs(spent - sum(_response_cost(r) for r in answered)) < 1e-9, spent
    recorded = sum(r["efficiency"]["cost_usd"] for r in results(out))
    assert abs(spent - recorded) < 1e-6, (spent, recorded)
    text = ledger_path(home()).read_text()
    key = CANARY_KEYS[ANTHROPIC]
    assert "canary" not in text and key[:8] not in text, "the ledger holds the key or part of it"
    assert stat.S_IMODE(ledger_path(home()).stat().st_mode) == 0o600


def test_ben_001_ledger_add_from_a_results_directory_once_only(tmp_path: Path) -> None:
    # A round run on another machine: its results directory, with its own
    # ledger elsewhere.
    env = other_home(tmp_path / "elsewhere")
    assert run_bench("ledger", "init", env=env).code == 0
    done, out, _, _ = paid_round(tmp_path / "run", "from-elsewhere", total=100.0, env=env)
    assert done.code == 0, f"exit {done.code}\n{done.err}"
    records = results(out)

    # Here there is no ledger: `add --from` makes it, one line per record.
    assert not ledger_path(home()).exists()
    added = run_bench("ledger", "add", "--from", out)
    assert added.code == 0, added.err
    lines = ledger_lines(home())
    assert len(lines) == len(records), (len(lines), len(records))
    assert {line["round"] for line in lines} == {"from-elsewhere"}
    assert {line["key"] for line in lines} == {KEY}
    spent = sum(line["cost_usd"] for line in lines)
    assert abs(spent - sum(r["efficiency"]["cost_usd"] for r in records)) < 1e-9
    assert stat.S_IMODE(ledger_path(home()).stat().st_mode) == 0o600

    # The same round again is refused, and the ledger is unchanged.
    before = ledger_path(home()).read_bytes()
    again = run_bench("ledger", "add", "--from", out)
    assert again.code != 0, "a round was added twice"
    assert "from-elsewhere" in again.err, again.err
    assert ledger_path(home()).read_bytes() == before


def test_ben_001_ledger_show_prints_spent_and_left_per_key() -> None:
    write_ledger(home(), 6.56)
    shown = run_bench("ledger", "show")
    assert shown.code == 0, shown.err
    line = next(line for line in shown.out.splitlines() if KEY in line)
    assert "6.56" in line and "193.44" in line, shown.out
    assert any("OPENROUTER_API_KEY" in line for line in shown.out.splitlines()), shown.out


def test_ben_001_a_ledger_line_that_does_not_parse_is_an_error(tmp_path: Path) -> None:
    write_ledger(home(), 1.0)
    with ledger_path(home()).open("a") as ledger:
        ledger.write("{not json\n")
    shown = run_bench("ledger", "show")
    assert shown.code != 0, shown.out
    assert "spent.jsonl" in shown.err, shown.err
    done, _, requests, _ = paid_round(tmp_path, "broken-ledger", total=100.0)
    assert done.code != 0, "a run went on over a broken ledger"
    assert requests == [], "the model was asked over a broken ledger"


# ---- 4. the stop and the dry run -----------------------------------------------------------


def test_ben_001_the_stop_counts_a_requests_worst_case_against_whats_left(
    tmp_path: Path,
) -> None:
    # $0.50 left of a $1.00 total. A request's worst case is its input plus
    # 1,000,000 output tokens at $1 per million: over what is left, although
    # the fake's answer (20 output tokens) would cost far less. The round's
    # own cap is roomy: only the total stops it, before the first request.
    write_ledger(home(), 0.50)
    done, _, requests, _ = paid_round(tmp_path, "worst-case", total=1.0, max_tokens=1_000_000)
    assert "Traceback" not in done.err, done.err
    assert done.code == 5, f"exit {done.code}\n{done.err}"
    assert KEY in done.err, done.err
    assert requests == [], f"{len(requests)} requests were sent past the total's worst case"
    assert len(ledger_lines(home())) == 1, "the ledger changed with nothing sent"


def test_ben_001_the_total_stops_the_second_round_before_it_passes(tmp_path: Path) -> None:
    # What one round spends, measured with room to spare.
    env = other_home(tmp_path / "calibration-home")
    assert run_bench("ledger", "init", env=env).code == 0
    calibration, _, measured, _ = paid_round(
        tmp_path / "calibration", "calibration", total=1000.0, env=env
    )
    assert calibration.code == 0, calibration.err
    one_round = sum(_response_cost(r) for r in measured if r.status == 200)
    assert one_round > 0

    # A total of one and a half rounds: the first round runs whole, the
    # second stops before a request that could pass the total.
    total = round(1.5 * one_round, 9)
    assert run_bench("ledger", "init").code == 0
    first, _, _, _ = paid_round(tmp_path / "first", "first", total=total)
    assert first.code == 0, f"exit {first.code}\n{first.err}"
    second, _, requests, _ = paid_round(tmp_path / "second", "second", total=total)
    assert "Traceback" not in second.err, second.err
    assert second.code == 5, f"exit {second.code}\n{second.err}"
    assert KEY in second.err, second.err
    lines = ledger_lines(home())
    spent = sum(line["cost_usd"] for line in lines)
    assert spent <= total, f"the key spent ${spent:.9f} of a ${total:.9f} total"
    # Every answered request of the second round is in the ledger.
    answered = [r for r in requests if r.status == 200]
    assert len([line for line in lines if line["round"] == "second"]) == len(answered)


def _dry_round(tmp_path: Path, total: float) -> Path:
    # A loopback provider: only such a round takes its totals from the
    # caps.toml beside it (the architect's ruling on #450); a billed one is
    # held to bench/rounds/caps.toml.
    model = {"provider": "anthropic", "id": "test-frontier-1", "base_url": "http://127.0.0.1:9"}
    config = base_config(models=[model])
    config["budget_usd"] = 1_000_000.0
    path = write_round(tmp_path, config, estimates=ESTIMATES)
    (tmp_path / "caps.toml").write_text(dump_toml({KEY: total}))
    return path


def test_ben_001_the_dry_run_refuses_an_estimate_past_whats_left(run_cli, tmp_path: Path) -> None:
    path = _dry_round(tmp_path / "measure", 1_000_000.0)
    write_ledger(home(), 0.0)
    planned = run_cli("run", "--dry-run", "--json", path)
    assert planned.code == 0, planned.err
    estimate = planned.json()["estimated_cost_usd"]
    assert estimate > 0

    # Twice the estimate in all, and half the estimate left: refused.
    path = _dry_round(tmp_path / "short", 2 * estimate)
    write_ledger(home(), 1.5 * estimate)
    refused = run_cli("run", "--dry-run", path)
    assert refused.code == 3, f"exit {refused.code}\n{refused.out}\n{refused.err}"
    assert KEY in refused.out + refused.err

    # The same total with the estimate and more left: within budget.
    write_ledger(home(), 0.5 * estimate)
    allowed = run_cli("run", "--dry-run", path)
    assert allowed.code == 0, f"exit {allowed.code}\n{allowed.out}\n{allowed.err}"


# ---- #481: a record is counted once, not a round name ----------------------------------------
#
# The architect's issue #481: `ledger add --from DIR` adds every record of DIR
# that is not in the ledger yet, and refuses (non-zero, naming how many records
# were there already) only when it would add nothing. A record is known by
# something a rerun cannot repeat: its round, its attempt and its start time.
# Lines written before the attempt was on them are matched by round, key,
# model, time and cost. A run's own lines, and `regrade.jsonl`'s lines, are
# counted once too. Choices these tests leave to the fix: which fields name
# the attempt, and how a ledger line carries them; they assert counts and
# totals only.

ROUND_481 = "rerun-round"
JUDGE_481 = {"provider": ANTHROPIC, "id": "test-judge-1", "key": KEY}
RECORD_FIXTURE = Path(__file__).parent / "fixtures" / "result-record.json"


def _attempt(task_id: str, started_at: str, cost: float) -> dict[str, Any]:
    """A valid record of round ``ROUND_481``: a dogfood attempt in C2 on the
    Anthropic model, repetition 0, started at ``started_at``, costing
    ``cost`` USD, with no judge cost."""
    record = json.loads(RECORD_FIXTURE.read_text())
    record.update(
        round=ROUND_481,
        suite="dogfood",
        task_id=task_id,
        condition="C2",
        model={"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC]},
        repetition=0,
        started_at=started_at,
    )
    record["efficiency"]["cost_usd"] = cost
    record["efficiency"].pop("judge_cost_usd", None)
    return record


def _results_481(directory: Path, records: list[dict[str, Any]]) -> Path:
    """A results directory of ``records``, its manifest naming the round,
    the model with its key, and the judge."""
    directory.mkdir(parents=True)
    with (directory / "results.jsonl").open("w") as out:
        for record in records:
            out.write(json.dumps(record) + "\n")
    manifest = {
        "round": ROUND_481,
        "models": [{"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC], "key": KEY}],
        "judge": JUDGE_481,
    }
    (directory / "manifest.json").write_text(json.dumps(manifest))
    return directory


def _spent() -> float:
    return sum(line["cost_usd"] for line in ledger_lines(home()))


def _cost(records: list[dict[str, Any]]) -> float:
    return sum(record["efficiency"]["cost_usd"] for record in records)


def _names_count(message: str, count: int) -> bool:
    return re.search(rf"(?<![\d.]){count}(?![\d.])", message) is not None


# A round stopped after two attempts, and the same round run again into a new
# results directory, as the pilot was (`aborted-1-pilot-anthropic`, then
# `pilot-anthropic`). The rerun repeats the first run's attempts, at new start
# times; `t2` costs the same in both runs. Two of the rerun's attempts start in
# the same second at the same cost (attempts run at once): neither is the
# other.
STOPPED_481 = [
    _attempt("t1", "2026-12-24T09:30:00Z", 0.10),
    _attempt("t2", "2026-12-24T09:31:00Z", 0.20),
]
RERUN_481 = [
    _attempt("t1", "2026-12-24T10:00:00Z", 0.11),
    _attempt("t2", "2026-12-24T10:01:00Z", 0.20),
    _attempt("t3", "2026-12-24T10:02:00Z", 0.30),
    _attempt("t4", "2026-12-24T10:02:00Z", 0.30),
]


def _refused_adding_nothing(directory: Path, count: int) -> None:
    before = ledger_path(home()).read_bytes()
    again = run_bench("ledger", "add", "--from", directory)
    assert again.code != 0, f"{directory.name}: an add of nothing new exited 0\n{again.out}"
    assert ledger_path(home()).read_bytes() == before, f"{directory.name}: the ledger changed"
    assert _names_count(again.err, count), (
        f"{directory.name}: the refusal does not name its {count} records already there: "
        f"{again.err}"
    )


@pytest.mark.parametrize("order", ["stopped first", "rerun first"])
def test_ben_001_ledger_add_two_directories_of_one_round(tmp_path: Path, order: str) -> None:
    stopped = _results_481(tmp_path / "aborted-1-rerun-round", STOPPED_481)
    rerun = _results_481(tmp_path / "rerun-round", RERUN_481)
    first, second = (stopped, rerun) if order == "stopped first" else (rerun, stopped)
    sizes = {stopped: len(STOPPED_481), rerun: len(RERUN_481)}

    added = run_bench("ledger", "add", "--from", first)
    assert added.code == 0, added.err
    assert len(ledger_lines(home())) == sizes[first]
    added = run_bench("ledger", "add", "--from", second)
    assert added.code == 0, f"{order}: the round's second directory was refused: {added.err}"
    assert len(ledger_lines(home())) == len(STOPPED_481) + len(RERUN_481), ledger_lines(home())
    total = _cost(STOPPED_481) + _cost(RERUN_481)
    assert abs(_spent() - total) < 1e-9, (order, _spent(), total)

    # A third add, of either, adds nothing.
    for directory in (first, second):
        _refused_adding_nothing(directory, sizes[directory])
    assert abs(_spent() - total) < 1e-9, (order, _spent(), total)


def test_ben_001_ledger_add_after_own_run_adds_nothing(tmp_path: Path) -> None:
    # The run writes the ledger itself, one line per response, through the
    # real callgate against the recorded provider.
    assert run_bench("ledger", "init").code == 0
    done, out, requests, _ = paid_round(tmp_path, "own-run", total=100.0)
    assert done.code == 0, f"exit {done.code}\n{done.err}"
    records = results(out)
    assert records and requests, "the run made no attempt"
    spent = _spent()
    assert abs(spent - _cost(records)) < 1e-6, (spent, _cost(records))

    _refused_adding_nothing(out, len(records))
    assert abs(_spent() - spent) < 1e-12


def test_ben_001_ledger_add_old_lines_without_id(tmp_path: Path) -> None:
    # A ledger made by today's code: `ledger add --from` the stopped run's
    # directory wrote one line per record, of these five keys and no more,
    # its time the record's start.
    stopped = _results_481(tmp_path / "aborted-1-rerun-round", STOPPED_481)
    rerun = _results_481(tmp_path / "rerun-round", RERUN_481)
    old = [
        {
            "time": record["started_at"],
            "round": ROUND_481,
            "key": KEY,
            "model": MODEL,
            "cost_usd": record["efficiency"]["cost_usd"],
        }
        for record in STOPPED_481
    ]
    path = ledger_path(home())
    path.parent.mkdir(parents=True)
    path.parent.chmod(0o700)
    path.write_text("".join(json.dumps(line) + "\n" for line in old))
    path.chmod(0o600)

    # The same directory with the new code: nothing added.
    _refused_adding_nothing(stopped, len(STOPPED_481))
    assert ledger_lines(home()) == old

    # The round's second directory is added in full, and the old lines stay.
    added = run_bench("ledger", "add", "--from", rerun)
    assert added.code == 0, f"the round's second directory was refused: {added.err}"
    lines = ledger_lines(home())
    assert lines[: len(old)] == old, "an old line was changed"
    assert len(lines) == len(old) + len(RERUN_481), lines
    total = _cost(STOPPED_481) + _cost(RERUN_481)
    assert abs(_spent() - total) < 1e-9, (_spent(), total)
    _refused_adding_nothing(stopped, len(STOPPED_481))


def _regrade_481(directory: Path, attempt: str, task_id: str, cost: float, previous: str) -> None:
    """One line of ``regrade.jsonl`` as ``bench regrade`` writes it: the
    attempt judged again, and what the judge cost. No time is on it."""
    line = {
        "attempt": attempt,
        "suite": "dogfood",
        "task_id": task_id,
        "passed_before": False,
        "passed_after": True,
        "grade_error": None,
        "judge_model": {"provider": JUDGE_481["provider"], "id": JUDGE_481["id"]},
        "cost_usd": cost,
        "config_hash": STOPPED_481[0]["config_hash"],
        "record_sha256": f"{len(previous):064x}",
        "previous": previous,
    }
    with (directory / "regrade.jsonl").open("a") as out:
        out.write(json.dumps(line) + "\n")


def test_ben_001_ledger_add_regrade_once(tmp_path: Path) -> None:
    rerun = _results_481(tmp_path / "rerun-round", RERUN_481)
    # The attempt's name as its raw directory has it (`runner.attempt_name`).
    attempt = re.sub(
        r"[^A-Za-z0-9._-]", "-", f"dogfood-t1-C2-{ANTHROPIC}-{MODEL_IDS[ANTHROPIC]}-r0"
    ).strip("-.")
    _regrade_481(rerun, attempt, "t1", 0.05, "judge.1.json")
    added = run_bench("ledger", "add", "--from", rerun)
    assert added.code == 0, added.err
    total = _cost(RERUN_481) + 0.05
    assert abs(_spent() - total) < 1e-9, (_spent(), total)
    _refused_adding_nothing(rerun, len(RERUN_481))

    # The same attempt judged again later, at the same cost: a second cost,
    # added once, and only it.
    _regrade_481(rerun, attempt, "t1", 0.05, "judge.2.json")
    lines = len(ledger_lines(home()))
    added = run_bench("ledger", "add", "--from", rerun)
    assert added.code == 0, f"a later regrade's cost was refused: {added.err}"
    assert len(ledger_lines(home())) == lines + 1, ledger_lines(home())[lines:]
    total += 0.05
    assert abs(_spent() - total) < 1e-9, (_spent(), total)
    _refused_adding_nothing(rerun, len(RERUN_481))
    assert abs(_spent() - total) < 1e-9, (_spent(), total)


def test_ben_001_ledger_add_after_own_regrade_adds_nothing(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The tester's point 2 on #481: a regrade with the ledger present
    # writes the ledger itself, one line per judge response; a later
    # `add --from` of its results must not count its `regrade.jsonl` lines
    # again.
    from fakes import Answer, FakeProvider, replay
    from test_ben_002_regrade import FAILURE, judged_results, of_round, regrade_round

    results = judged_results(tmp_path, attempts=2)
    monkeypatch.setenv(KEY, CANARY_KEYS[ANTHROPIC])
    assert run_cli("ledger", "init").code == 0
    from callgate_bench.config import load_config

    with FakeProvider(replay(*[Answer(FAILURE)] * 2)) as fake:
        path = of_round(results, regrade_round(tmp_path, fake))
        # The records name the round the regrade runs under, as a run's do
        # (the helper's records carry another test's round name), before it
        # runs: what a run makes (the tester's nit on ff95f23c).
        name = load_config(path).name
        rows = [json.loads(line) for line in (results / "results.jsonl").read_text().splitlines()]
        (results / "results.jsonl").write_text(
            "".join(json.dumps({**row, "round": name}) + "\n" for row in rows)
        )
        judge = {"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC], "key": KEY}
        (results / "manifest.json").write_text(
            json.dumps({"round": name, "models": [judge], "judge": judge})
        )
        # Totals beside the loopback round, so the regrade writes the ledger.
        (path.parent / "caps.toml").write_text(dump_toml({KEY: 100.0}))
        done = run_cli("regrade", "--results", results, path)
    assert done.code == 0, done.err
    lines = ledger_lines(home())
    assert len(lines) == 2 and all(line["cost_usd"] > 0 for line in lines), lines

    before = ledger_path(home()).read_bytes()
    again = run_bench("ledger", "add", "--from", results)
    assert again.code != 0, f"an own regrade's costs were added again\n{again.err}"
    assert ledger_path(home()).read_bytes() == before
    assert _names_count(again.err, 2), again.err


# ---- #481, the ruling on old lines a run wrote itself (8042999380) ----------------------------
#
# A ledger written by a run before #481 has one line per response, at the
# response's time and with no `entry`: neither `entry` nor the five-key match
# pairs those lines with records, timed at the attempt's start. An old line
# belongs to the record of its round, key and model whose span (its start
# to its start plus its latency, and its judge's time) holds its time; a
# record is held when its old lines sum to its cost, within the rounding.
# Any doubt adds, never skips.

FIXTURES_481 = Path(__file__).parent / "fixtures" / "ledger-481"


def _install(ledger: Path, lines: list[str] | None = None) -> None:
    """``ledger``'s lines (or ``lines``) as this home's ledger, 0600 in 0700."""
    path = ledger_path(home())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    path.write_text(ledger.read_text() if lines is None else "".join(lines))
    path.chmod(0o600)


def test_ben_001_ledger_add_after_a_run_that_wrote_old_lines_adds_nothing() -> None:
    # (a) A ledger written by a run at main's code (85e13ceb), then `add
    # --from` its directory: nothing added.
    _install(FIXTURES_481 / "own-run" / "spent.jsonl")
    _refused_adding_nothing(FIXTURES_481 / "own-run" / "results", 3)


@pytest.mark.parametrize("order", ["stopped first", "rerun first"])
def test_ben_001_ledger_add_of_a_stopped_run_and_its_rerun_both_self_written(order: str) -> None:
    # (b) A stopped run and its rerun into a second directory, both writing
    # the ledger: nothing added for either, in either order.
    _install(FIXTURES_481 / "rerun" / "spent.jsonl")
    stopped, rerun = FIXTURES_481 / "rerun" / "stopped", FIXTURES_481 / "rerun" / "rerun"
    for directory, count in ((stopped, 2), (rerun, 3))[:: 1 if order == "stopped first" else -1]:
        _refused_adding_nothing(directory, count)


def test_ben_001_ledger_add_adds_a_record_whose_old_lines_do_not_sum_to_its_cost() -> None:
    # (c) One old line removed: that record's whole cost is added, and the
    # message names the record and both sums. The ledger may read more than
    # was spent, never less.
    lines = (FIXTURES_481 / "own-run" / "spent.jsonl").read_text().splitlines(keepends=True)
    records = results(FIXTURES_481 / "own-run" / "results")
    removed = json.loads(lines[2])
    _install(FIXTURES_481 / "own-run" / "spent.jsonl", lines[:2] + lines[3:])
    added = run_bench("ledger", "add", "--from", FIXTURES_481 / "own-run" / "results")
    assert added.code == 0, added.err
    (new,) = ledger_lines(home())[len(lines) - 1 :]
    record = records[1]
    assert new["cost_usd"] == record["efficiency"]["cost_usd"], (new, record)
    assert record["task_id"] in added.err, added.err
    held = record["efficiency"]["cost_usd"] - removed["cost_usd"]
    assert f"{held:.6f}" in added.err and f"{record['efficiency']['cost_usd']:.6f}" in added.err
    spent = sum(json.loads(line)["cost_usd"] for line in lines)
    assert _spent() >= spent - 1e-12, (_spent(), spent)


def test_ben_001_ledger_add_holds_a_stopped_runs_last_record_before_the_reruns_lines() -> None:
    # (d) The stopped directory's last record that cost something is
    # followed in time by the rerun's lines: its span ends at its own end,
    # so those lines are not its, and it is held, not added again.
    _install(FIXTURES_481 / "rerun" / "spent.jsonl")
    stopped = results(FIXTURES_481 / "rerun" / "stopped")
    last = max((r for r in stopped if r["efficiency"]["cost_usd"]), key=lambda r: r["started_at"])
    # The rerun's lines: from its first attempt's start on (the tester's nit
    # on 47d5ce4c: read from the rerun's own records, not a literal).
    rerun_start = min(r["started_at"] for r in results(FIXTURES_481 / "rerun" / "rerun"))
    later = [
        line
        for line in ledger_lines(home())
        if line["time"] > last["started_at"] and line["time"] >= rerun_start
    ]
    assert later, "the fixture has no line of the rerun after the stopped run"
    _refused_adding_nothing(FIXTURES_481 / "rerun" / "stopped", 2)


def test_ben_001_ledger_add_check_says_what_it_would_add_and_writes_nothing() -> None:
    # Condition 5: `--check` prints what `add --from` would add and writes
    # nothing: exit 0 when it would add something, the refusal's exit when
    # nothing.
    lines = (FIXTURES_481 / "own-run" / "spent.jsonl").read_text().splitlines(keepends=True)
    _install(FIXTURES_481 / "own-run" / "spent.jsonl", lines[:2] + lines[3:])
    before = ledger_path(home()).read_bytes()
    checked = run_bench("ledger", "add", "--from", FIXTURES_481 / "own-run" / "results", "--check")
    assert checked.code == 0, checked.err
    assert ledger_path(home()).read_bytes() == before, "--check wrote the ledger"
    assert "would add 1 line" in checked.out + checked.err, (checked.out, checked.err)
    _install(FIXTURES_481 / "own-run" / "spent.jsonl")
    before = ledger_path(home()).read_bytes()
    nothing = run_bench("ledger", "add", "--from", FIXTURES_481 / "own-run" / "results", "--check")
    assert nothing.code != 0, nothing.out
    assert ledger_path(home()).read_bytes() == before
    assert _names_count(nothing.err, 3), nothing.err


@pytest.mark.parametrize(
    "line",
    [
        {"attempt": "dogfood-t1-C2", "cost_usd": 0.05},
        {"previous": "judge.1.json", "cost_usd": 0.05},
        {"cost_usd": 0.05},
        {"attempt": 7, "previous": "judge.1.json", "cost_usd": 0.05},
        {"attempt": "dogfood-t1-C2", "previous": 7, "cost_usd": 0.05},
    ],
    ids=[
        "attempt-only",
        "previous-only",
        "neither",
        "attempt-not-a-string",
        "previous-not-a-string",
    ],
)
def test_ben_001_ledger_add_refuses_a_regrade_line_with_no_attempt_or_previous(
    tmp_path: Path, line: dict[str, Any]
) -> None:
    # The architect's read of #484: a regrade's cost is known by the attempt
    # it judged and the judge record it moved aside; a line that lacks
    # either (or names one with something other than text) cannot be
    # counted once, so the add is refused, naming it, and the ledger is
    # unchanged. Two lines with no attempt and one previous would share an
    # identity, and the second would not be counted (the tester's 8045348744).
    rerun = _results_481(tmp_path / "rerun-round", RERUN_481)
    with (rerun / "regrade.jsonl").open("w") as out:
        out.write(json.dumps(line) + "\n")
    added = run_bench("ledger", "add", "--from", rerun)
    assert added.code != 0, added.err
    assert "regrade.jsonl" in added.err and "line 1" in added.err, added.err
    assert not ledger_path(home()).exists() or not ledger_lines(home())
