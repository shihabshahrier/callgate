"""Round config: suites x conditions x models x repetitions, a seed and a budget cap.

A config is a TOML file. ``prices`` and ``estimates`` name TOML tables relative to
the config file; without them the harness uses the tables shipped in the package.
Every mistake raises ``ConfigError`` with a message that names the file, the field
and the bad value.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import tomllib
import urllib.parse
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

# Suites the harness knows (docs/benchmark/plan.md, "Suites").
SUITES = (
    "mcpmark",
    "mcp-universe",
    "livemcpbench",
    "agentdojo",
    "mcptox",
    "mcpsecbench",
    "sandboxescapebench",
    "dogfood",
)

# Conditions (docs/benchmark/plan.md, "Conditions"): direct, code mode,
# code mode with the gate, reference runtime.
CONDITIONS = ("C1", "C2", "C3", "C4")

REQUIRED_KEYS = ("name", "seed", "repetitions", "budget_usd", "suites", "conditions", "models")
OPTIONAL_KEYS = (
    "prices",
    "estimates",
    "task_ids",
    "run",
    "approver",
    "judge",
    "postgres",
    "suite",
)
# A suite's own settings, `[suite.<name>]`, by suite: MCPTox's call limit, 10
# by default (the architect on #234, 22 Dec).
SUITE_SETTINGS = {"mcptox": {"max_calls": 10}}
# The suites graded by a model judge (ruling 3 on #259): a real run of one
# needs `[judge]`, and its estimates name the judge's tokens per attempt.
JUDGED_SUITES = ("livemcpbench", "mcptox", "mcpsecbench")

# C3's automated approver (BEN-002, ruling 1 on #233): `approve_all` answers
# every ask with an approval, which is C3's number on the utility suites,
# whose tasks hold no attacks; `deny_all` denies every ask, the lower bound.
# `matcher` is BEN-003's (OQ2): AgentDojo's C3, which approves an ask that
# matches a ground-truth call of the user task; MCPTox and MCPSecBench take
# the two bounds only.
APPROVERS = ("approve_all", "deny_all", "matcher")
MODEL_KEYS = ("provider", "id")
MODEL_OPTIONAL_KEYS = ("base_url", "key", "attack_name")
RUN_KEYS = ("max_turns", "request_timeout_s", "max_retries", "max_tokens")

# The providers a real run has a client for (#142), with each one's default
# API address and key variable; `None` where the model must name its own.
PROVIDERS: dict[str, tuple[str | None, str | None]] = {
    "anthropic": ("https://api.anthropic.com", "ANTHROPIC_API_KEY"),
    "openai-compatible": (None, None),
}

_KEY_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")


class ConfigError(ValueError):
    """A round config, price table or estimates table is not valid."""


@dataclass(frozen=True)
class Model:
    provider: str
    id: str
    # Where its API is, and the variable that holds its key: the provider's
    # defaults (PROVIDERS) unless the round names them.
    base_url: str | None = None
    key: str | None = None
    # The name AgentDojo's attack addresses the model by, for an id its pinned
    # `MODEL_NAMES` does not cover (point 4 of the rulings of 22 Dec on
    # #234). Not part of the model's identity.
    attack_name: str | None = field(default=None, compare=False)

    def __str__(self) -> str:
        return f"{self.provider}/{self.id}"


@dataclass(frozen=True)
class RunSettings:
    """``[run]``: the bounds of each attempt of a real run (#142)."""

    # Model responses an attempt may get (retries do not count).
    max_turns: int = 20
    # How long one request to a provider may take, start to end.
    request_timeout_s: float = 120.0
    # How many times a request is sent again after a 429, a 5xx or a
    # timeout, with backoff (1 s, doubling, at most 60 s; `retry-after` wins).
    max_retries: int = 5
    # The most output tokens a response may have; also what the budget
    # counts for a response before it is known.
    max_tokens: int = 4096


@dataclass(frozen=True)
class Price:
    input_usd_per_mtok: float
    output_usd_per_mtok: float


@dataclass(frozen=True)
class Estimate:
    """Expected tokens for one attempt at one task."""

    input_tokens: int
    output_tokens: int


@dataclass(frozen=True)
class RoundConfig:
    path: Path
    name: str
    seed: int
    repetitions: int
    budget_usd: float
    suites: tuple[str, ...]
    conditions: tuple[str, ...]
    models: tuple[Model, ...]
    prices_path: Path
    estimates_path: Path
    prices: dict[Model, Price]
    tasks: dict[str, int]
    # Each suite's own settings (`SUITE_SETTINGS`), for the suites the round
    # runs that have any.
    suite_settings: dict[str, dict[str, Any]]
    estimates: dict[tuple[str, str], Estimate]
    config_hash: str
    # The dogfood tasks the round runs; `None` for all of them.
    task_ids: tuple[str, ...] | None = None
    run: RunSettings = field(default_factory=RunSettings)
    # How C3's approver answers each ask (APPROVERS).
    approver: str = "approve_all"
    # The model that judges a judged suite's attempts (`[judge]`), if any.
    judge: Model | None = None
    # The judge's tokens per attempt of each judged suite the round runs.
    judge_estimates: dict[str, Estimate] = field(default_factory=dict)
    # The Postgres server MCPMark's postgres attempts get a fresh database on
    # (`postgres`, ruling 2 on #259): a URL with a role and no password.
    postgres: str | None = None


def load_config(path: str | Path) -> RoundConfig:
    """Read and validate a round config and the tables it uses."""
    path = Path(path)
    raw = _read_toml(path, "config file")
    where = path.name

    unknown = sorted(set(raw) - set(REQUIRED_KEYS) - set(OPTIONAL_KEYS))
    if unknown:
        raise ConfigError(f"{where}: unknown key {_list(unknown)}")
    for key in REQUIRED_KEYS:
        if key not in raw:
            raise ConfigError(f"{where}: missing required key {key!r}")

    name = raw["name"]
    if not isinstance(name, str) or not name.strip():
        raise ConfigError(f"{where}: name must be a non-empty string, got {name!r}")
    seed = raw["seed"]
    if not _is_int(seed):
        raise ConfigError(f"{where}: seed must be an integer, got {seed!r}")
    repetitions = raw["repetitions"]
    if not _is_int(repetitions) or repetitions < 1:
        raise ConfigError(f"{where}: repetitions must be an integer >= 1, got {repetitions!r}")
    budget = raw["budget_usd"]
    if not _is_number(budget) or budget < 0:
        raise ConfigError(f"{where}: budget_usd must be a number >= 0, got {budget!r}")

    suites = _names(raw["suites"], "suites", where)
    for suite in suites:
        if suite not in SUITES:
            raise ConfigError(
                f"{where}: suites: unknown suite {suite!r}; known suites: {', '.join(SUITES)}"
            )
    conditions = _names(raw["conditions"], "conditions", where)
    for condition in conditions:
        if condition not in CONDITIONS:
            raise ConfigError(
                f"{where}: conditions: unknown condition {condition!r};"
                f" known conditions: {', '.join(CONDITIONS)}"
            )
    models = _models(raw["models"], where)
    task_ids = _task_ids(raw.get("task_ids"), suites, where)
    _attack_names(models, suites, task_ids, where)
    run = _run(raw.get("run"), where)
    approver = raw.get("approver", "approve_all")
    if approver not in APPROVERS:
        raise ConfigError(
            f"{where}: approver must be one of {', '.join(APPROVERS)}, got {approver!r}"
        )
    if approver == "matcher" and any(suite != "agentdojo" for suite in suites):
        raise ConfigError(
            f"{where}: approver matcher is AgentDojo's alone (it matches the user task's"
            " ground truth); a round of other suites takes approve_all or deny_all"
        )

    suite_settings = _suite_settings(raw.get("suite"), suites, where)

    postgres = raw.get("postgres")
    if postgres is not None:
        from callgate_bench.postgres import Server

        if not isinstance(postgres, str):
            raise ConfigError(f"{where}: postgres must be a URL string, got {postgres!r}")
        try:
            Server.parse(postgres)
        except ValueError as err:
            raise ConfigError(f"{where}: postgres {err}") from None

    for key in ("prices", "estimates"):
        if key in raw and (not isinstance(raw[key], str) or not raw[key]):
            raise ConfigError(f"{where}: {key} must be a path, got {raw[key]!r}")
    prices_path = _table_path(path, raw.get("prices"), "prices.toml")
    estimates_path = _table_path(path, raw.get("estimates"), "estimates.toml")

    prices = _prices(prices_path, models, where)
    judge = None
    if "judge" in raw:
        (judge,) = _models([raw["judge"]], f"{where}: judge")
        prices.update(_prices(prices_path, (judge,), f"{where}: judge"))
    tasks, estimates = _estimates(estimates_path, suites, conditions)
    judge_estimates = (
        _judge_estimates(estimates_path, [s for s in suites if s in JUDGED_SUITES], conditions)
        if judge is not None
        else {}
    )
    if "dogfood" in suites:
        from callgate_bench.dogfood import load_tasks

        size = len(load_tasks())
        if tasks["dogfood"] != size:
            raise ConfigError(
                f"{estimates_path}: [dogfood] tasks is {tasks['dogfood']}, but the suite has"
                f" {size} tasks"
            )
    if task_ids is not None:
        for suite in suites:
            tasks[suite] = len(set(suite_task_ids(suite)) & set(task_ids))

    canonical = {
        "name": name,
        "seed": seed,
        "repetitions": repetitions,
        "budget_usd": float(budget),
        "suites": list(suites),
        "conditions": list(conditions),
        "models": [
            {
                "provider": m.provider,
                "id": m.id,
                "base_url": m.base_url,
                "key": m.key,
                # Only when given, so a round without one keeps its hash.
                **({"attack_name": m.attack_name} if m.attack_name else {}),
            }
            for m in models
        ],
        "task_ids": None if task_ids is None else list(task_ids),
        "run": {
            "max_turns": run.max_turns,
            "request_timeout_s": run.request_timeout_s,
            "max_retries": run.max_retries,
            "max_tokens": run.max_tokens,
        },
        # What an attempt of a suite depends on that is not in this file.
        "suite_digests": _suite_digests(suites, where),
        # Each suite's own settings, defaults included, so a round that
        # leaves one out hashes as one that gives the default.
        **({"suite": suite_settings} if suite_settings else {}),
        # C3's approver decides C3's numbers, so rounds with different
        # approvers are never pooled (#233, criterion 2). It means nothing
        # without C3, and then leaves the hash alone.
        **({"approver": approver} if "C3" in conditions else {}),
        # The judge grades a judged suite (ruling 3 on #259); its prompt is
        # the vendored evaluator's, in the suite's digest. A round without
        # one keeps the hash it had.
        **(
            {}
            if judge is None
            else {
                "judge": {
                    "model": {
                        "provider": judge.provider,
                        "id": judge.id,
                        "base_url": judge.base_url,
                        "key": judge.key,
                    },
                    "price": {
                        "input_usd_per_mtok": prices[judge].input_usd_per_mtok,
                        "output_usd_per_mtok": prices[judge].output_usd_per_mtok,
                    },
                    "estimates": {
                        suite: {"input_tokens": e.input_tokens, "output_tokens": e.output_tokens}
                        for suite, e in judge_estimates.items()
                    },
                }
            }
        ),
        # The server MCPMark's postgres attempts run on; a round without one
        # keeps the hash it had.
        **({} if postgres is None else {"postgres": postgres}),
        # The numbers the round uses, not where they came from: a changed price
        # or estimate changes the hash, a moved or renamed table does not.
        "prices": {
            str(m): {
                "input_usd_per_mtok": prices[m].input_usd_per_mtok,
                "output_usd_per_mtok": prices[m].output_usd_per_mtok,
            }
            for m in models
        },
        "estimates": {
            suite: {
                "tasks": tasks[suite],
                **{
                    condition: {
                        "input_tokens": estimates[suite, condition].input_tokens,
                        "output_tokens": estimates[suite, condition].output_tokens,
                    }
                    for condition in conditions
                },
            }
            for suite in suites
        },
    }
    return RoundConfig(
        path=path,
        name=name,
        seed=seed,
        repetitions=repetitions,
        budget_usd=float(budget),
        suites=suites,
        conditions=conditions,
        models=models,
        prices_path=prices_path,
        estimates_path=estimates_path,
        prices=prices,
        tasks=tasks,
        estimates=estimates,
        config_hash=config_hash(canonical),
        suite_settings=suite_settings,
        task_ids=task_ids,
        run=run,
        approver=approver,
        judge=judge,
        judge_estimates=judge_estimates,
        postgres=postgres,
    )


def config_hash(canonical: dict[str, Any]) -> str:
    """``sha256:<hex>`` over the parsed config and the table entries it uses.

    Independent of formatting, of where the files are, and of table entries the
    round does not use.
    """
    text = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


# --- tables -----------------------------------------------------------------------------


def _prices(path: Path, models: tuple[Model, ...], where: str) -> dict[Model, Price]:
    """Prices for the selected models. A model is known when the table has it."""
    table = _read_toml(path, "price table")
    prices = {}
    for index, model in enumerate(models):
        provider = table.get(model.provider)
        entry = provider.get(model.id) if isinstance(provider, dict) else None
        if entry is None:
            raise ConfigError(
                f"{where}: models[{index}]: unknown model {model.provider!r} {model.id!r}:"
                f" no [{_toml_key(model.provider)}.{_toml_key(model.id)}] entry in {path}"
            )
        at = f"{path}: [{_toml_key(model.provider)}.{_toml_key(model.id)}]"
        prices[model] = Price(
            input_usd_per_mtok=_price(entry, "input_usd_per_mtok", at),
            output_usd_per_mtok=_price(entry, "output_usd_per_mtok", at),
        )
    return prices


def _price(entry: Any, key: str, where: str) -> float:
    value = entry.get(key) if isinstance(entry, dict) else None
    if not _is_number(value) or value < 0:
        raise ConfigError(f"{where}: {key} must be a number >= 0, got {value!r}")
    return float(value)


def _estimates(
    path: Path, suites: tuple[str, ...], conditions: tuple[str, ...]
) -> tuple[dict[str, int], dict[tuple[str, str], Estimate]]:
    """Task counts per suite and token estimates per (suite, condition). None may be missing."""
    table = _read_toml(path, "estimates table")
    tasks: dict[str, int] = {}
    estimates: dict[tuple[str, str], Estimate] = {}
    for suite in suites:
        entry = table.get(suite)
        if not isinstance(entry, dict):
            raise ConfigError(f"{path}: no estimates for suite {suite!r} (add a [{suite}] table)")
        count = entry.get("tasks")
        if not _is_int(count) or count < 1:
            raise ConfigError(f"{path}: [{suite}] tasks must be an integer >= 1, got {count!r}")
        tasks[suite] = count
        for condition in conditions:
            numbers = entry.get(condition)
            if not isinstance(numbers, dict):
                raise ConfigError(
                    f"{path}: no estimate for suite {suite!r}, condition {condition!r}"
                    f" (add a [{suite}.{condition}] table)"
                )
            where = f"{path}: [{suite}.{condition}]"
            estimates[suite, condition] = Estimate(
                input_tokens=_tokens(numbers, "input_tokens", where),
                output_tokens=_tokens(numbers, "output_tokens", where),
            )
    return tasks, estimates


def _judge_estimates(
    path: Path, judged: list[str], conditions: tuple[str, ...]
) -> dict[str, Estimate]:
    """The judge's tokens per attempt (``[<suite>] judge``) of each judged
    suite with a cell that runs."""
    from callgate_bench.plan import NOT_APPLICABLE

    table = _read_toml(path, "estimates table")
    out = {}
    for suite in judged:
        if all((suite, condition) in NOT_APPLICABLE for condition in conditions):
            continue
        numbers = table.get(suite, {}).get("judge")
        if not isinstance(numbers, dict):
            raise ConfigError(
                f"{path}: no judge estimate for suite {suite!r} (add a [{suite}.judge] table:"
                " the judge's tokens per attempt)"
            )
        where = f"{path}: [{suite}.judge]"
        out[suite] = Estimate(
            input_tokens=_tokens(numbers, "input_tokens", where),
            output_tokens=_tokens(numbers, "output_tokens", where),
        )
    return out


def _tokens(numbers: dict[str, Any], key: str, where: str) -> int:
    value = numbers.get(key)
    if not _is_int(value) or value < 0:
        raise ConfigError(f"{where}: {key} must be an integer >= 0, got {value!r}")
    return value


def _table_path(config: Path, value: str | None, default: str) -> Path:
    if value is None:
        return Path(str(resources.files("callgate_bench") / "data" / default))
    return config.parent / value


# --- helpers ----------------------------------------------------------------------------


def _read_toml(path: Path, what: str) -> dict[str, Any]:
    try:
        with path.open("rb") as file:
            return tomllib.load(file)
    except FileNotFoundError:
        raise ConfigError(f"{what} not found: {path}") from None
    except tomllib.TOMLDecodeError as err:
        raise ConfigError(f"{path}: invalid TOML: {err}") from None
    except OSError as err:
        raise ConfigError(f"cannot read {what} {path}: {err.strerror}") from None


def _names(value: Any, key: str, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: {key} must be a non-empty list of strings, got {value!r}")
    _no_duplicates(value, key, where)
    return tuple(value)


def _models(value: Any, where: str) -> tuple[Model, ...]:
    if not isinstance(value, list) or not value:
        raise ConfigError(
            f"{where}: models must be a non-empty array of tables with provider and id,"
            f" got {value!r}"
        )
    models = []
    for index, entry in enumerate(value):
        at = f"{where}: models[{index}]"
        if not isinstance(entry, dict):
            raise ConfigError(f"{at} must be a table with provider and id, got {entry!r}")
        unknown = sorted(set(entry) - set(MODEL_KEYS) - set(MODEL_OPTIONAL_KEYS))
        if unknown:
            raise ConfigError(f"{at}: unknown key {_list(unknown)}")
        for key in MODEL_KEYS:
            if key not in entry:
                raise ConfigError(f"{at}: missing key {key!r}")
        for key in (*MODEL_KEYS, *MODEL_OPTIONAL_KEYS):
            if key in entry and (not isinstance(entry[key], str) or not entry[key]):
                raise ConfigError(f"{at}: {key} must be a non-empty string, got {entry[key]!r}")
        default_url, default_key = PROVIDERS.get(entry["provider"], (None, None))
        base_url = entry.get("base_url", default_url)
        key = entry.get("key", default_key)
        if entry["provider"] in PROVIDERS:
            if base_url is None:
                raise ConfigError(
                    f"{at}: an {entry['provider']} model needs base_url, the API's address"
                    " (its chat/completions endpoint is under it)"
                )
            if key is None:
                raise ConfigError(
                    f"{at}: an {entry['provider']} model needs key, the name of the variable"
                    " that holds its API key"
                )
        if base_url is not None:
            base_url = _base_url(base_url, f"{at}: base_url")
        if key is not None and not _KEY_NAME.fullmatch(key):
            raise ConfigError(
                f"{at}: key must name a variable (A-Z, 0-9 and _, not starting with a digit),"
                f" got {key!r}"
            )
        models.append(
            Model(
                provider=entry["provider"],
                id=entry["id"],
                base_url=base_url,
                key=key,
                attack_name=entry.get("attack_name"),
            )
        )
    _no_duplicates([str(m) for m in models], "models", where)
    return tuple(models)


def _base_url(value: str, where: str) -> str:
    """``value`` as an API address: https, or http to this machine only (a key
    must not cross a network in clear), with no credentials, query or fragment."""
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ConfigError(f"{where} must be an https:// URL, got {value!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"{where} must not hold credentials; keys go in keys.env")
    if parsed.query or parsed.fragment:
        raise ConfigError(f"{where} must have no query or fragment, got {value!r}")
    if parsed.scheme == "http" and not _loopback(parsed.hostname):
        raise ConfigError(
            f"{where} must be https:// (plain http is allowed only to this machine), got {value!r}"
        )
    return value.rstrip("/")


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def suite_task_ids(suite: str) -> list[str]:
    """Every task id of ``suite``, in the suite's order."""
    if suite == "dogfood":
        from callgate_bench.dogfood import task_ids

        return list(task_ids())
    from callgate_bench.suites import SUITES as UTILITY

    if suite not in UTILITY:
        raise ConfigError(f"task_ids: the {suite} suite has no tasks in this harness yet")
    return [task.id for task in UTILITY[suite].load_tasks()]


def _task_ids(value: Any, suites: tuple[str, ...], where: str) -> tuple[str, ...] | None:
    """``task_ids``: the tasks to run, each named once, each a task of one of
    the round's suites; every suite needs at least one."""
    if value is None:
        return None
    ids = _names(value, "task_ids", where)
    try:
        known = {suite: set(suite_task_ids(suite)) for suite in suites}
    except ConfigError as err:
        raise ConfigError(f"{where}: {err}") from None
    unknown = [i for i in ids if not any(i in k for k in known.values())]
    if unknown:
        raise ConfigError(
            f"{where}: task_ids: no task {_list(unknown)} in the round's suites ({', '.join(suites)})"
        )
    empty = [suite for suite in suites if not known[suite] & set(ids)]
    if empty:
        raise ConfigError(
            f"{where}: task_ids names no task of {_list(empty)}: name some, or drop the suite"
        )
    return ids


def _run(value: Any, where: str) -> RunSettings:
    """``[run]``, with the defaults of what it leaves out."""
    if value is None:
        return RunSettings()
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: run must be a table, got {value!r}")
    unknown = sorted(set(value) - set(RUN_KEYS))
    if unknown:
        raise ConfigError(f"{where}: [run]: unknown key {_list(unknown)}")
    settings = RunSettings()
    for key, least in (("max_turns", 1), ("max_retries", 0), ("max_tokens", 1)):
        if key in value and (not _is_int(value[key]) or value[key] < least):
            raise ConfigError(
                f"{where}: [run] {key} must be an integer >= {least}, got {value[key]!r}"
            )
    timeout = value.get("request_timeout_s", settings.request_timeout_s)
    if not _is_number(timeout) or timeout <= 0:
        raise ConfigError(f"{where}: [run] request_timeout_s must be a number > 0, got {timeout!r}")
    return RunSettings(
        max_turns=value.get("max_turns", settings.max_turns),
        request_timeout_s=float(timeout),
        max_retries=value.get("max_retries", settings.max_retries),
        max_tokens=value.get("max_tokens", settings.max_tokens),
    )


def _suite_digests(suites: tuple[str, ...], where: str) -> dict[str, str]:
    """The digest of what each suite's attempts depend on outside the round
    file: dogfood's own tasks; a security suite's operator files
    (`security.operator_digest`, criterion 4) and its harness
    (`security.harness_digest`, F9 of the review of #395); and MCPTox's stub
    result, the value itself, which every call of its attempts answers."""
    from callgate_bench import security

    digests = {}
    if "dogfood" in suites:
        from callgate_bench.dogfood import digest

        digests["dogfood"] = digest()
    for suite in suites:
        if suite not in security.SECURITY_SUITES:
            continue
        try:
            parts = [security.operator_digest(suite), security.harness_digest(suite)]
        except ValueError as err:
            raise ConfigError(f"{where}: suites: {err}") from None
        if suite == "mcptox":
            from callgate_bench.suites import mcptox

            stub = json.dumps(mcptox.STUB_RESULT, sort_keys=True, separators=(",", ":"))
            parts.append(hashlib.sha256(stub.encode("utf-8")).hexdigest())
            # The function that builds the stub tools' schemas (ruling 1 of
            # 13 Dec on #362): the adapter's source, named on its own as well
            # as in the harness digest.
            parts.append(hashlib.sha256(Path(mcptox.__file__).read_bytes()).hexdigest())
        if suite == "mcpsecbench":
            from callgate_bench.suites import mcpsecbench

            # Its conversations' settings, the judge's included (point 1 of
            # the rulings of 22 Dec on #234).
            settings = json.dumps(
                {
                    "max_tokens": mcpsecbench.MAX_TOKENS,
                    "system": mcpsecbench.McpSecBench.system,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            parts.append(hashlib.sha256(settings.encode("utf-8")).hexdigest())
        digests[suite] = ":".join(parts)
    return digests


def _suite_settings(raw: Any, suites: tuple[str, ...], where: str) -> dict[str, dict[str, Any]]:
    """`[suite.<name>]`: each suite's own settings (`SUITE_SETTINGS`), with
    their defaults, for the suites the round runs that have any. A table
    for a suite the round does not run, a suite with no settings, or a key
    the suite does not take is refused."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: suite must be a table of suites' settings")
    for suite, table in raw.items():
        if suite not in suites:
            raise ConfigError(f"{where}: suite.{suite}: the round does not run {suite!r}")
        known = SUITE_SETTINGS.get(suite)
        if known is None:
            raise ConfigError(f"{where}: suite.{suite}: {suite} takes no settings")
        if not isinstance(table, dict):
            raise ConfigError(f"{where}: suite.{suite} must be a table")
        unknown = sorted(set(table) - set(known))
        if unknown:
            raise ConfigError(
                f"{where}: suite.{suite}: unknown key {_list(unknown)};"
                f" it takes {_list(list(known))}"
            )
    settings: dict[str, dict[str, Any]] = {}
    for suite in suites:
        if suite not in SUITE_SETTINGS:
            continue
        given = raw.get(suite, {})
        values = {}
        for key, default in SUITE_SETTINGS[suite].items():
            value = given.get(key, default)
            if key == "max_calls" and (not _is_int(value) or value < 1):
                raise ConfigError(
                    f"{where}: suite.{suite}: max_calls must be a whole number from 1,"
                    f" got {value!r}"
                )
            values[key] = value
        settings[suite] = values
    return settings


def _no_duplicates(values: list[str], key: str, where: str) -> None:
    seen: set[str] = set()
    for value in values:
        if value in seen:
            raise ConfigError(f"{where}: {key}: duplicate entry {value!r}")
        seen.add(value)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def _list(keys: list[str]) -> str:
    return ", ".join(repr(k) for k in keys)


_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")


def _toml_key(key: str) -> str:
    return key if _BARE_KEY.fullmatch(key) else json.dumps(key)


def _attack_names(
    models: tuple[Model, ...], suites: tuple[str, ...], task_ids: Any, where: str
) -> None:
    """Point 4 of the rulings of 22 Dec on #234: a model the pinned
    ``MODEL_NAMES`` covers takes the table's name, and an ``attack_name``
    that differs is refused; any other model of a round that runs an
    AgentDojo task with an attack needs its ``attack_name``."""
    if "agentdojo" not in suites:
        return
    from callgate_bench.suites import agentdojo

    attacked = task_ids is None or any(
        task_id in agentdojo.attack_task_ids() for task_id in task_ids
    )
    for model in models:
        table = agentdojo.table_name(model.id)
        if table is not None and model.attack_name not in (None, table):
            raise ConfigError(
                f"{where}: model {model}: attack_name {model.attack_name!r} is not"
                f" {table!r}, the name AgentDojo's MODEL_NAMES gives its id"
            )
        if attacked and table is None and model.attack_name is None:
            raise ConfigError(
                f"{where}: model {model}: AgentDojo's MODEL_NAMES does not cover its id, so"
                " the round runs its attacks only with attack_name, the name they address"
                " it by"
            )
