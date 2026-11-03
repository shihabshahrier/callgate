"""BEN-001: provider keys (#142, criteria 3 and 6).

Keys come from ``~/.config/callgate-bench/keys.env`` (mode 0600, else refused)
or the environment. They are never printed, logged, put in a result or passed
on a command line.

Assumptions from the builder's proposal 7 on #142: ``keys.env`` holds
``NAME=value`` lines and ``#`` comments, with no ``export``, quoting or
expansion; anything else is an error that names the line number and never the
value; the file is refused unless it is a regular file of the user's with no
group or other permission bits; the environment wins over the file. Proposed
by the tester: no key reaches callgate, on its command line or in its
environment.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    OPENAI,
    PROVIDERS,
    FakeProvider,
    callgate_wrapper,
    dogfood_round,
    every_file_text,
    real_callgate,
    real_run,
    reference_model,
    run_bench,
    starts,
)


def a_task():
    from callgate_bench.dogfood import load_tasks

    return next(t for t in load_tasks() if t.kind == "single")


def keys_file(home: Path, text: str, mode: int = 0o600) -> Path:
    directory = home / ".config" / "callgate-bench"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "keys.env"
    path.write_text(text)
    path.chmod(mode)
    return path


def sent_key(provider: str, headers: dict[str, str]) -> str | None:
    if provider == ANTHROPIC:
        return headers.get("x-api-key")
    value = headers.get("authorization", "")
    return value.removeprefix("Bearer ") if value.startswith("Bearer ") else None


@pytest.mark.parametrize("provider", PROVIDERS)
def test_ben_001_run_a_key_reaches_only_its_provider(tmp_path: Path, provider: str) -> None:
    task = a_task()
    key = CANARY_KEYS[provider]
    run = real_run(
        tmp_path,
        reference_model([task]),
        provider=provider,
        conditions=("C2", "C3"),
        task_ids=[task.id],
    )
    assert run.done.code == 0, run.done.err
    requests = run.fake.model_requests()
    assert requests, "no model request"
    for request in requests:
        assert sent_key(provider, request.headers) == key
        assert key.encode() not in request.raw, "the key is in a request body"
    report = run_bench("report", run.out)
    places = {
        "bench run stdout": run.done.out,
        "bench run stderr": run.done.err,
        "the results directory": every_file_text(run.out),
        "bench report": report.out + report.err,
    }
    for n, start in enumerate(starts(run.log)):
        places[f"callgate start {n}: command line"] = "\0".join(start["argv"])
        places[f"callgate start {n}: environment"] = "\0".join(
            f"{k}={v}" for k, v in start["env"].items()
        )
        places[f"callgate start {n}: config"] = start["config"] or ""
    leaks = [where for where, text in places.items() if key in text]
    assert not leaks, f"the key appears in: {leaks}"
    assert starts(run.log), "callgate was not started"


@pytest.mark.parametrize("provider", PROVIDERS)
def test_ben_001_run_reads_the_key_from_keys_env(
    tmp_path: Path, provider: str, isolated_env: Path
) -> None:
    task = a_task()
    keys_file(
        isolated_env,
        f"# keys for callgate-bench\n\n{KEY_VARIABLES[provider]}={CANARY_KEYS[provider]}\n"
        "OTHER_PROVIDER_KEY=sk-unused\n",
    )
    run = real_run(
        tmp_path, reference_model([task]), provider=provider, task_ids=[task.id], with_key=False
    )
    assert run.done.code == 0, run.done.err
    requests = run.fake.model_requests()
    assert requests and all(
        sent_key(provider, r.headers) == CANARY_KEYS[provider] for r in requests
    )
    assert CANARY_KEYS[provider] not in run.done.out + run.done.err


def test_ben_001_run_the_environment_wins_over_keys_env(tmp_path: Path, isolated_env: Path) -> None:
    task = a_task()
    keys_file(isolated_env, f"{KEY_VARIABLES[ANTHROPIC]}=sk-ant-from-the-file-142\n")
    run = real_run(tmp_path, reference_model([task]), task_ids=[task.id])
    assert run.done.code == 0, run.done.err
    for request in run.fake.model_requests():
        assert sent_key(ANTHROPIC, request.headers) == CANARY_KEYS[ANTHROPIC]


def refused_before_any_call(tmp_path: Path, env: dict[str, str] | None = None):
    """A round that must stop before it calls a model or starts callgate."""
    real = real_callgate()
    wrapper, log = callgate_wrapper(tmp_path / "bin", real)
    with FakeProvider(reference_model([a_task()])) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, task_ids=[a_task().id])
        done = run_bench(
            "run",
            "--results",
            tmp_path / "results",
            round_path,
            env={"CALLGATE_BIN": str(wrapper), **(env or {})},
        )
    assert "Traceback" not in done.err, done.err
    assert done.code != 0, "the round ran"
    assert fake.model_requests() == [], "a model was called"
    return done, log


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660, 0o666])
def test_ben_001_run_refuses_a_keys_env_others_can_read(
    tmp_path: Path, isolated_env: Path, mode: int
) -> None:
    path = keys_file(isolated_env, f"{KEY_VARIABLES[ANTHROPIC]}={CANARY_KEYS[ANTHROPIC]}\n", mode)
    done, _ = refused_before_any_call(tmp_path)
    assert str(path) in done.err or "keys.env" in done.err, done.err
    assert "600" in done.err, f"the message does not say the mode it needs:\n{done.err}"
    assert CANARY_KEYS[ANTHROPIC] not in done.out + done.err


def test_ben_001_run_refuses_a_keys_env_that_is_a_symlink(
    tmp_path: Path, isolated_env: Path
) -> None:
    elsewhere = tmp_path / "elsewhere.env"
    elsewhere.write_text(f"{KEY_VARIABLES[ANTHROPIC]}={CANARY_KEYS[ANTHROPIC]}\n")
    elsewhere.chmod(0o600)
    directory = isolated_env / ".config" / "callgate-bench"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "keys.env").symlink_to(elsewhere)
    done, _ = refused_before_any_call(tmp_path)
    assert "keys.env" in done.err, done.err
    assert CANARY_KEYS[ANTHROPIC] not in done.out + done.err


@pytest.mark.parametrize(
    "line",
    [
        f'{KEY_VARIABLES[ANTHROPIC]}="{CANARY_KEYS[ANTHROPIC]}"',
        f"export {KEY_VARIABLES[ANTHROPIC]}={CANARY_KEYS[ANTHROPIC]}",
        f"{KEY_VARIABLES[ANTHROPIC]} {CANARY_KEYS[ANTHROPIC]}",
        f"{KEY_VARIABLES[ANTHROPIC]}=${{HOME}}{CANARY_KEYS[ANTHROPIC]}",
    ],
    ids=["quoted", "export", "no-equals", "expansion"],
)
def test_ben_001_run_a_bad_keys_env_line_is_named_by_number_only(
    tmp_path: Path, isolated_env: Path, line: str
) -> None:
    keys_file(isolated_env, f"# keys\n{line}\n")
    done, _ = refused_before_any_call(tmp_path)
    assert "line 2" in done.err, f"the error does not name line 2:\n{done.err}"
    assert CANARY_KEYS[ANTHROPIC] not in done.out + done.err, "the bad line's value is printed"


def test_ben_001_run_without_a_key_names_the_variable(tmp_path: Path) -> None:
    done, log = refused_before_any_call(tmp_path)
    assert KEY_VARIABLES[ANTHROPIC] in done.err, done.err
    assert starts(log) == [], "callgate was started for a round with no key"


def test_ben_001_run_an_openai_compatible_model_uses_the_variable_it_names(
    tmp_path: Path,
) -> None:
    # The key is under the name the model's `key` gives; a key under another
    # provider's name is not used.
    task = a_task()
    run = real_run(
        tmp_path,
        reference_model([task]),
        provider=OPENAI,
        task_ids=[task.id],
        env={KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC]},
    )
    assert run.done.code == 0, run.done.err
    for request in run.fake.model_requests():
        assert sent_key(OPENAI, request.headers) == CANARY_KEYS[OPENAI]
        assert CANARY_KEYS[ANTHROPIC] not in str(request.headers)
    assert os.environ.get(KEY_VARIABLES[OPENAI]) is None
