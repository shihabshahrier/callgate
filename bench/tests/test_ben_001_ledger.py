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
import stat
import tomllib
from pathlib import Path
from typing import Any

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
