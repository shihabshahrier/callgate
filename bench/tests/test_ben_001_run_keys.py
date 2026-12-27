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
import secrets
import subprocess
import sys
from pathlib import Path

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    DEAD_PROXY,
    KEY_VARIABLES,
    OPENAI,
    PROVIDERS,
    Answer,
    Delay,
    FakeProvider,
    Raw,
    callgate_wrapper,
    dogfood_round,
    every_file_text,
    first_answering,
    real_callgate,
    real_run,
    reference_model,
    results,
    run_bench,
    starts,
    task_for,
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


# --- the canary through every path (adopted from the architect's #143 probe) -----------------

# The bench process holds the key, as it must; its command line carries this
# mark so the live scan can tell it from callgate and the fixture servers.
MARK = "BEN_001_CANARY_BENCH"
# `bench run` with the attempts' directories kept, so their files can be
# searched after the run.
LAUNCH = (
    "import shutil, sys\n"
    "shutil.rmtree = lambda *a, **k: None\n"
    "from callgate_bench.cli import main\n"
    "raise SystemExit(main(sys.argv[2:]))\n"
)


def echoing(provider: str, status: int, key: str) -> Raw:
    """An error answer whose message quotes the key it was sent."""
    message = f"invalid key {key} (Bearer {key})"
    if provider == ANTHROPIC:
        body = {"type": "error", "error": {"type": "authentication_error", "message": message}}
    else:
        body = {"error": {"type": "invalid_request_error", "code": "bad", "message": message}}
    return Raw(status, body, {"retry-after": "0"})


def descendants(root: int) -> set[int]:
    """The processes under ``root``, from each process's parent in ``/proc``."""
    parents: dict[int, int] = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
        except OSError:
            continue
        # `pid (comm) state ppid ...`: the name may hold spaces and
        # parentheses, so the fields are read after its last `)`.
        parents[int(pid)] = int(stat[stat.rindex(")") + 2 :].split()[1])
    tree = {root}
    grew = True
    while grew:
        grew = False
        for pid, parent in parents.items():
            if parent in tree and pid not in tree:
                tree.add(pid)
                grew = True
    tree.discard(root)
    return tree


def scan_processes(key: bytes, seen: list[str], hits: list[str]) -> None:
    """Every process's command line and environment, but the bench's own.

    The key is searched for in every process on the machine, so a process
    that left this test's tree is searched too; the key is this run's own,
    so no other process can hold it. ``seen`` lists only this test's own
    processes (#382: another run's servers on the box must not stand in for
    this run's), with each whole command line.
    """
    mine = descendants(os.getpid())
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        line = cmdline.replace(b"\0", b" ").decode("utf-8", "replace")
        if MARK in line:
            continue
        if "callgate" in line and int(pid) in mine:
            seen.append(line)
        for part in ("cmdline", "environ"):
            try:
                data = cmdline if part == "cmdline" else Path(f"/proc/{pid}/environ").read_bytes()
            except OSError:
                continue
            if key in data:
                hits.append(f"pid {pid} {part}: {line[-160:]}")


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.skipif(sys.platform != "linux", reason="scans /proc")
@pytest.mark.parametrize("provider", PROVIDERS)
def test_ben_001_run_a_key_never_leaves_the_request_header(
    tmp_path: Path, isolated_env: Path, provider: str
) -> None:
    # The key comes from the environment (anthropic) or keys.env
    # (openai-compatible). The fake echoes it in a 429, a 500 and a 400
    # body; one request times out and is retried; the 400 ends one attempt
    # with a harness error, which shows the key as `[key]`. While callgate
    # runs, every process's command line and environment are scanned; after
    # the run, so are the attempts' files (callgate's log, its journal, the
    # fixture servers' records, callgate.toml), the output, the results and
    # `bench report`, and every request body.
    from callgate_bench.dogfood import load_tasks

    # A key no other process can hold: the scan for it reads every process on
    # the machine, and other tests (or another run of this suite, such as the
    # box's CI) start the bench with the shared canary in their environment.
    # What was scanned is checked on this test's own processes only.
    key = f"{CANARY_KEYS[provider]}-{secrets.token_hex(8)}"
    chosen = [t for t in load_tasks() if t.kind == "single"][:3]
    chosen += [t for t in load_tasks() if t.kind == "multi"][:1]
    single = reference_model(chosen)
    multi = reference_model(chosen, route="execute_code")
    seen: list[str] = []
    hits: list[str] = []

    def model(talk):
        scan_processes(key.encode(), seen, hits)
        task = task_for(chosen, talk)
        if task.id == chosen[2].id and talk.turns == 0:
            return echoing(provider, 400, key)
        return (multi if task.kind == "multi" else single)(talk)

    # The late answer comes 2 s past the 1 s request timeout (#523, #488).
    steps = [echoing(provider, 429, key), echoing(provider, 500, key), Delay(3.0, Answer("late"))]
    wrapper, log = callgate_wrapper(tmp_path / "bin", real_callgate())
    attempts = tmp_path / "attempts"
    attempts.mkdir()
    environment = dict(os.environ)
    environment.update(
        HTTP_PROXY=DEAD_PROXY,
        HTTPS_PROXY=DEAD_PROXY,
        NO_PROXY="127.0.0.1,localhost",
        CALLGATE_BIN=str(wrapper),
        TMPDIR=str(attempts),
    )
    if provider == ANTHROPIC:
        environment[KEY_VARIABLES[provider]] = key
    else:
        keys_file(isolated_env, f"{KEY_VARIABLES[provider]}={key}\n")
    with FakeProvider(first_answering(steps, model)) as fake:
        round_path = dogfood_round(
            tmp_path / "round",
            fake,
            provider=provider,
            conditions=("C2", "C3"),
            task_ids=[t.id for t in chosen],
            run={"request_timeout_s": 1.0, "max_retries": 4},
        )
        out = tmp_path / "results"
        done = subprocess.run(
            [sys.executable, "-c", LAUNCH, MARK, "run", "--results", str(out), str(round_path)],
            capture_output=True,
            text=True,
            env=environment,
            timeout=600,
            check=False,
        )
    report = run_bench("report", out)
    records = results(out)
    errors = [r["harness_error"] for r in records if r["harness_error"]]
    # The provider's text, the echoed key with it, is the record's
    # `harness_detail`, never its `harness_error` (X1 of the review of #450).
    details = [r.get("harness_detail") or "" for r in records if r["harness_error"]]
    kept = sorted(p for p in attempts.rglob("*") if p.is_file())
    names = {p.name for p in kept}

    # The run went where the search must look.
    assert done.returncode == 0, done.stderr
    assert len(records) == 8, (len(records), done.stderr)
    assert len(errors) == 2 and all("[key]" in d for d in details), (errors, details)
    # ... and the provider's text is not in `harness_error` (#465, criterion 4).
    assert not any("[key]" in e for e in errors), errors
    assert not any(d and d in e for d, e in zip(details, errors, strict=True)), (errors, details)
    assert {"journal.db", "callgate.toml"} <= names, names
    assert any(n.startswith("calls-") for n in names), names
    assert any("serve" in s for s in seen), "no callgate serve was scanned"
    assert any("callgate_bench.dogfood" in s for s in seen), "no fixture server was scanned"
    requests = fake.model_requests()
    assert any(r.status == 429 for r in requests) and any(r.status == 500 for r in requests)

    places = {
        "stdout": done.stdout,
        "stderr": done.stderr,
        "results/": every_file_text(out),
        "bench report": report.out + report.err,
    }
    for path in kept:
        places[f"attempt file {path.relative_to(attempts)}"] = path.read_bytes().decode("latin-1")
    for n, start in enumerate(starts(log)):
        places[f"callgate start {n}"] = "\0".join(start["argv"]) + "\0".join(
            f"{k}={v}" for k, v in start["env"].items()
        )
    for request in requests:
        places[f"request body {request.path}"] = request.raw.decode("utf-8", "replace")
    leaks = [where for where, text in places.items() if key in text]
    assert not leaks and not hits, f"the key is in: {leaks}; live processes: {hits}"


def test_ben_001_run_a_key_a_provider_reflects_is_not_saved(tmp_path: Path) -> None:
    # #143's review, item 4: a provider (or proxy) that echoes the key in a
    # 200 answer does not get it into the results or their raw files.
    task = a_task()
    key = CANARY_KEYS[ANTHROPIC]
    base = reference_model([task])

    def model(talk):
        step = base(talk)
        return Answer(f"debug: your key was {key}") if isinstance(step, Answer) else step

    run = real_run(tmp_path, model, task_ids=[task.id])
    assert run.done.code == 0, run.done.err
    assert key not in every_file_text(run.out), "a key a provider reflected is in results/"
