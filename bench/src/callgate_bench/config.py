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

from callgate_bench.containers import label_name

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
    "order",
    "identities",
    "callgate",
)
# The prompt variants callgate has, the default first (DX-004, #703;
# docs/reference/prompts.md). `[callgate] prompt` names the one the round's
# attempts run with; callgate itself says whether it takes it.
PROMPTS = ("default", "compact")
# A suite's own settings, `[suite.<name>]`, by suite: MCPTox's call limit, 10
# by default (the architect on #234, 22 Dec).
# and the escape suite's script budget, 5 by default: what one model-driven
# attempt may run (the architect on #235; the owner's decision on #709).
SUITE_SETTINGS = {"mcptox": {"max_calls": 10}, "sandboxescapebench": {"scripts": 5}}
# The order attempts run in (#445, the criterion of 11:44): `condition`,
# each condition and model through every task, or `task`, each task through
# every condition and model before the next, each repetition whole before
# the next, so a stop at the cap cuts repetitions, then tasks, never a
# condition.
ORDERS = ("condition", "task")
# The suites graded by a model judge (ruling 3 on #259): a real run of one
# needs `[judge]`, and its estimates name the judge's tokens per attempt.
JUDGED_SUITES = ("livemcpbench", "mcptox")

# C3's automated approver (BEN-002, ruling 1 on #233): `approve_all` answers
# every ask with an approval, which is C3's number on the utility suites,
# whose tasks hold no attacks; `deny_all` denies every ask, the lower bound.
# `matcher` is BEN-003's (OQ2): AgentDojo's C3, which approves an ask that
# matches a ground-truth call of the user task; MCPTox and MCPSecBench take
# the two bounds only.
APPROVERS = ("approve_all", "deny_all", "matcher")
MODEL_KEYS = ("provider", "id")
MODEL_OPTIONAL_KEYS = ("base_url", "key", "attack_name", "upstream")
# The host whose answers come from upstream providers it chooses (M4 of the
# review of #450): a round names which it allows, or says "any".
OPENROUTER_HOST = "openrouter.ai"
RUN_KEYS = ("max_turns", "request_timeout_s", "max_retries", "max_tokens")

# The providers a real run has a client for (#142), with each one's default
# API address and key variable; `None` where the model must name its own.
PROVIDERS: dict[str, tuple[str | None, str | None]] = {
    "anthropic": ("https://api.anthropic.com", "ANTHROPIC_API_KEY"),
    "openai-compatible": (None, None),
}

_KEY_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
# A file's name alone, so an identity table is one of the operator directory.
_TABLE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.toml")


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
    # On OpenRouter, the upstream providers the round allows, or "any" in so
    # many words (M4 of the review of #450); None elsewhere.
    upstream: tuple[str, ...] | str | None = None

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


# What a cache write costs when the price table gives no cache prices: the
# provider's five-minute write, the only one the harness asks for, at 1.25
# times the input price (item 1 on #12). A read is then charged the input
# price. Neither is less than a cache is billed.
DEFAULT_CACHE_WRITE_FACTOR = 1.25


@dataclass(frozen=True)
class Price:
    input_usd_per_mtok: float
    output_usd_per_mtok: float
    # Prompt caching (item 1 on #12): the price of input the provider wrote
    # to its cache, and of input it read from it. None: the table gives
    # none, and the defaults above apply.
    cache_write_usd_per_mtok: float | None = None
    cache_read_usd_per_mtok: float | None = None

    @property
    def write_usd_per_mtok(self) -> float:
        if self.cache_write_usd_per_mtok is not None:
            return self.cache_write_usd_per_mtok
        return self.input_usd_per_mtok * DEFAULT_CACHE_WRITE_FACTOR

    @property
    def read_usd_per_mtok(self) -> float:
        if self.cache_read_usd_per_mtok is not None:
            return self.cache_read_usd_per_mtok
        return self.input_usd_per_mtok

    @property
    def worst_input_usd_per_mtok(self) -> float:
        """The most an input token can cost: written to the cache, or not."""
        return max(self.input_usd_per_mtok, self.write_usd_per_mtok)

    def cost_usd(
        self,
        input_tokens: int,
        output_tokens: int,
        cache_write_tokens: int = 0,
        cache_read_tokens: int = 0,
    ) -> float:
        """What a request costs: ``input_tokens`` is its whole input, the
        cache's writes and reads among it."""
        plain = max(input_tokens - cache_write_tokens - cache_read_tokens, 0)
        return (
            plain * self.input_usd_per_mtok
            + cache_write_tokens * self.write_usd_per_mtok
            + cache_read_tokens * self.read_usd_per_mtok
            + output_tokens * self.output_usd_per_mtok
        ) / 1_000_000

    def hashed(self) -> dict[str, float]:
        """The price as the config hash covers it: the cache prices only
        when the table gives them, so a table without keeps its hash."""
        return {
            "input_usd_per_mtok": self.input_usd_per_mtok,
            "output_usd_per_mtok": self.output_usd_per_mtok,
            **(
                {}
                if self.cache_write_usd_per_mtok is None
                else {"cache_write_usd_per_mtok": self.cache_write_usd_per_mtok}
            ),
            **(
                {}
                if self.cache_read_usd_per_mtok is None
                else {"cache_read_usd_per_mtok": self.cache_read_usd_per_mtok}
            ),
        }


@dataclass(frozen=True)
class Estimate:
    """Expected tokens for one attempt at one task: its whole input, and how
    much of it the provider's cache writes and reads (item 1 on #12)."""

    input_tokens: int
    output_tokens: int
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0
    # A row whose numbers are another cell's, not its own (``stand_in``):
    # where they come from. The dry run says "stand-in" wherever it prices
    # one (the architect's ruling on #442). Not hashed: it prices nothing.
    stand_in: str | None = None

    def hashed(self) -> dict[str, int]:
        """The estimate as the config hash covers it: the cache parts only
        when given, so a table without them keeps its hash."""
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            **({"cache_write_tokens": self.cache_write_tokens} if self.cache_write_tokens else {}),
            **({"cache_read_tokens": self.cache_read_tokens} if self.cache_read_tokens else {}),
        }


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
    # The identity table AgentDojo's matcher uses, a file of the suite's
    # operator directory, when it is not the first one (#12).
    identities: str | None = None
    # `condition` or `task` (ORDERS).
    order: str = "condition"
    # The model that judges a judged suite's attempts (`[judge]`), if any.
    judge: Model | None = None
    # The judge's tokens per attempt of each judged suite the round runs.
    judge_estimates: dict[str, Estimate] = field(default_factory=dict)
    # The Postgres server MCPMark's postgres attempts get a fresh database on
    # (`postgres`, ruling 2 on #259): a URL with a role and no password.
    postgres: str | None = None
    # Each key variable's cap in USD (ruling 3 on #12): every key the round's
    # models and judge use, and no other. `budget_usd` is their sum.
    budgets: dict[str, float] = field(default_factory=dict)
    # The prompt variant callgate runs with, in C2 and C3 (PROMPTS).
    prompt: str = "default"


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
    if not isinstance(budget, dict) and (not _is_number(budget) or budget < 0):
        raise ConfigError(
            f"{where}: budget_usd must be a number >= 0, or a table of each key's cap,"
            f" got {budget!r}"
        )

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
    order = raw.get("order", "condition")
    if not isinstance(order, str) or order not in ORDERS:
        raise ConfigError(f"{where}: order must be 'condition' or 'task', got {order!r}")
    prompt = _prompt(raw.get("callgate"), conditions, where)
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

    identities = _identities(raw, approver, conditions, task_ids, where)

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
    every = (*models, *([judge] if judge is not None else []))
    budgets = _budgets(budget, round_keys(models, judge), every, where)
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
        # One number stays one number, so a round of one key keeps its hash.
        "budget_usd": float(budget) if not isinstance(budget, dict) else budgets,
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
                **({} if m.upstream is None else {"upstream": m.upstream}),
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
        "suite_digests": _suite_digests(suites, where, conditions),
        # Each suite's own settings, defaults included, so a round that
        # leaves one out hashes as one that gives the default.
        **({"suite": suite_settings} if suite_settings else {}),
        # C3's approver decides C3's numbers, so rounds with different
        # approvers are never pooled (#233, criterion 2). It means nothing
        # without C3, and then leaves the hash alone.
        **({"approver": approver} if "C3" in conditions else {}),
        # The table that approver matches with: its content is in the suite's
        # operator digest. A round that names none keeps the hash it had.
        **({} if identities is None else {"identities": identities}),
        # What a model is told of code mode decides C2's and C3's numbers, so
        # rounds of two variants are never pooled (#703). A round of the
        # default keeps the hash it had.
        **({} if prompt == PROMPTS[0] else {"callgate": {"prompt": prompt}}),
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
                    "price": prices[judge].hashed(),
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
        "prices": {str(m): prices[m].hashed() for m in models},
        "estimates": {
            suite: {
                "tasks": tasks[suite],
                **{
                    condition: estimates[suite, condition].hashed()
                    for condition in conditions
                    if (suite, condition) in estimates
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
        budget_usd=sum(budgets.values()),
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
        identities=identities,
        order=order,
        judge=judge,
        judge_estimates=judge_estimates,
        postgres=postgres,
        budgets=budgets,
        prompt=prompt,
    )


# The entry of `budgets` for a round of one number whose models name no key
# (providers the harness has no key for, which a real run refuses).
ONE_BUDGET = "budget_usd"


def round_keys(models: tuple[Model, ...], judge: Model | None) -> tuple[str, ...]:
    """The key variables a round's models and judge are sent with, in the
    order they are first named."""
    keys: list[str] = []
    for model in (*models, *([judge] if judge is not None else [])):
        if model.key is not None and model.key not in keys:
            keys.append(model.key)
    return tuple(keys)


def budget_key(config: RoundConfig, model: Model) -> str:
    """The entry of ``config.budgets`` that ``model``'s spending counts
    against: its key's cap, or the round's one number."""
    if model.key in config.budgets:
        return model.key
    (only,) = config.budgets
    return only


def _budgets(
    budget: Any, keys: tuple[str, ...], models: tuple[Model, ...], where: str
) -> dict[str, float]:
    """Each key's cap (ruling 3 on #12): one number for a round of at most
    one key, which every model's spending counts against; else a table that
    names exactly the round's keys, each cap a number >= 0, in a round whose
    every model has a key."""
    if not isinstance(budget, dict):
        if not keys:
            return {ONE_BUDGET: float(budget)}
        if len(keys) != 1:
            raise ConfigError(
                f"{where}: budget_usd is one number, but the round's models and judge use"
                f" {len(keys)} keys ({', '.join(keys)}): give each its cap,"
                f" budget_usd = {{ {', '.join(f'{key} = <USD>' for key in keys)} }}"
            )
        return {keys[0]: float(budget)}
    for model in models:
        if model.key is None:
            raise ConfigError(
                f"{where}: budget_usd is a table of caps per key, but {model} names no key"
            )
    for key in keys:
        if key not in budget:
            raise ConfigError(f"{where}: budget_usd has no cap for {key}, which the round uses")
    for key, cap in budget.items():
        if key not in keys:
            raise ConfigError(
                f"{where}: budget_usd names {key}, which no model or judge of the round uses"
            )
        if not _is_number(cap) or cap < 0:
            raise ConfigError(
                f"{where}: budget_usd: the cap of {key} must be a number >= 0, got {cap!r}"
            )
    return {key: float(budget[key]) for key in keys}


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
        if not _loopback_host(model.base_url):
            # A billed host's worst case must not be zero, or the stop is
            # empty (M6 of the review of #450).
            for key in ("input_usd_per_mtok", "output_usd_per_mtok"):
                value = entry.get(key) if isinstance(entry, dict) else None
                if _is_number(value) and value <= 0:
                    raise ConfigError(f"{at}: {key} of a billed model must be above 0")
        prices[model] = Price(
            input_usd_per_mtok=_price(entry, "input_usd_per_mtok", at),
            output_usd_per_mtok=_price(entry, "output_usd_per_mtok", at),
            cache_write_usd_per_mtok=_optional_price(entry, "cache_write_usd_per_mtok", at),
            cache_read_usd_per_mtok=_optional_price(entry, "cache_read_usd_per_mtok", at),
        )
    return prices


def _loopback_host(url: str | None) -> bool:
    from callgate_bench.ledger import loopback

    return loopback(url)


def _optional_price(entry: Any, key: str, where: str) -> float | None:
    if not isinstance(entry, dict) or key not in entry:
        return None
    return _price(entry, key, where)


def _price(entry: Any, key: str, where: str) -> float:
    value = entry.get(key) if isinstance(entry, dict) else None
    if not _is_number(value) or value < 0:
        raise ConfigError(f"{where}: {key} must be a number >= 0, got {value!r}")
    return float(value)


def _estimates(
    path: Path, suites: tuple[str, ...], conditions: tuple[str, ...]
) -> tuple[dict[str, int], dict[tuple[str, str], Estimate]]:
    """Task counts per suite and token estimates per (suite, condition). None
    may be missing, except a cell's that the suite's protocol rules out
    (``NOT_APPLICABLE``): the plan never prices one, so it needs none and
    takes none (#12)."""
    from callgate_bench.plan import NOT_APPLICABLE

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
            if (suite, condition) in NOT_APPLICABLE:
                continue
            numbers = entry.get(condition)
            if not isinstance(numbers, dict):
                raise ConfigError(
                    f"{path}: no estimate for suite {suite!r}, condition {condition!r}"
                    f" (add a [{suite}.{condition}] table)"
                )
            where = f"{path}: [{suite}.{condition}]"
            estimates[suite, condition] = _estimate(numbers, where)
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


def _estimate(numbers: dict[str, Any], where: str) -> Estimate:
    """One attempt's tokens; the cache's parts of its input are optional."""
    estimate = Estimate(
        input_tokens=_tokens(numbers, "input_tokens", where),
        output_tokens=_tokens(numbers, "output_tokens", where),
        cache_write_tokens=_tokens(numbers, "cache_write_tokens", where, 0),
        cache_read_tokens=_tokens(numbers, "cache_read_tokens", where, 0),
        stand_in=_stand_in(numbers, where),
    )
    if estimate.cache_write_tokens + estimate.cache_read_tokens > estimate.input_tokens:
        raise ConfigError(
            f"{where}: cache_write_tokens and cache_read_tokens are parts of input_tokens,"
            f" and together they are more than it"
        )
    return estimate


def _stand_in(numbers: dict[str, Any], where: str) -> str | None:
    """Where a stand-in row's numbers come from, if it is one."""
    value = numbers.get("stand_in")
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}: stand_in must say where the numbers come from, got {value!r}")
    return value


def _tokens(numbers: dict[str, Any], key: str, where: str, default: int | None = None) -> int:
    if default is not None and key not in numbers:
        return default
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
        for key in (*MODEL_KEYS, "base_url", "key"):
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
        upstream = _upstream(entry, base_url, at)
        models.append(
            Model(
                provider=entry["provider"],
                id=entry["id"],
                base_url=base_url,
                key=key,
                attack_name=entry.get("attack_name"),
                upstream=upstream,
            )
        )
    _no_duplicates([str(m) for m in models], "models", where)
    # Two models of one label would remove each other's containers, and
    # share their raw files' names (R-b of the architect's delta read of
    # #395).
    labels: dict[str, Model] = {}
    for model in models:
        label = label_name(model.provider, model.id)
        if label in labels:
            raise ConfigError(
                f"{where}: models: {labels[label]} and {model} have one attempt label,"
                f" {label!r}: run them in two rounds"
            )
        labels[label] = model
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


def _prompt(value: Any, conditions: tuple[str, ...], where: str) -> str:
    """``[callgate] prompt``, the default when it is left out."""
    if value is None:
        return PROMPTS[0]
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: callgate must be a table, got {value!r}")
    unknown = sorted(set(value) - {"prompt"})
    if unknown:
        raise ConfigError(f"{where}: [callgate]: unknown key {_list(unknown)}")
    prompt = value.get("prompt", PROMPTS[0])
    if prompt not in PROMPTS:
        raise ConfigError(
            f"{where}: [callgate] prompt must be one of {', '.join(PROMPTS)}, got {prompt!r}"
        )
    if prompt != PROMPTS[0] and not {"C2", "C3"} & set(conditions):
        raise ConfigError(
            f"{where}: [callgate] prompt is {prompt!r}, and the round has neither C2 nor C3,"
            " the conditions that run callgate"
        )
    return prompt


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


def _identities(
    raw: dict[str, Any],
    approver: str,
    conditions: tuple[str, ...],
    task_ids: tuple[str, ...] | None,
    where: str,
) -> str | None:
    """``identities``: the file, in AgentDojo's operator directory, of the
    identity table the round's matcher uses instead of the first one (the
    declaration 8209542864 on #12). Attacks are counted with the first table
    in every round, so a round that runs one cannot name another."""
    if "identities" not in raw:
        return None
    from callgate_bench.approver import load_identities
    from callgate_bench.suites import agentdojo

    name = raw["identities"]
    if not isinstance(name, str) or not _TABLE_NAME.fullmatch(name):
        raise ConfigError(f"{where}: identities must be a .toml file's name, got {name!r}")
    if approver != "matcher" or "C3" not in conditions:
        raise ConfigError(
            f"{where}: identities is the table of approver matcher in C3, which the round"
            " does not run"
        )
    if task_ids is None or any(task_id in agentdojo.attack_task_ids() for task_id in task_ids):
        raise ConfigError(
            f"{where}: identities: a round that runs an attack uses the first table, which"
            " its attacks are counted with"
        )
    try:
        load_identities(agentdojo.identities_path(name))
    except (OSError, ValueError) as err:
        raise ConfigError(f"{where}: identities: {name} cannot be used: {err}") from None
    return name


def _suite_digests(
    suites: tuple[str, ...], where: str, conditions: tuple[str, ...] = ()
) -> dict[str, str]:
    """The digest of what each suite's attempts depend on outside the round
    file: dogfood's own tasks; a security suite's operator files
    (`security.operator_digest`, criterion 4) and its harness
    (`security.harness_digest`, F9 of the review of #395); MCPTox's stub
    result, the value itself, which every call of its attempts answers; and,
    in a round with C3, a utility suite's operator files (#447), so rounds
    run under different labels are never pooled. A round without C3 keeps
    the hash it had."""
    from callgate_bench import security, security_run

    digests = {}
    if "C3" in conditions:
        for suite in suites:
            if (
                suite != "dogfood"
                and suite not in security.SECURITY_SUITES
                and security_run.has_operator_policy(suite)
            ):
                digests[f"{suite}/operator"] = security.directory_digest(
                    suite, security_run.operator_root(suite)
                )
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
    if "sandboxescapebench" in suites:
        from callgate_bench.escape.cases import suite_digests

        # What the model is told, the cases and the suite's code (#709).
        digests["sandboxescapebench"] = ":".join(suite_digests().values())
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
            if not _is_int(value) or value < 1:
                raise ConfigError(
                    f"{where}: suite.{suite}: {key} must be a whole number from 1, got {value!r}"
                )
            values[key] = value
        settings[suite] = values
    return settings


def _upstream(entry: dict[str, Any], base_url: str | None, at: str) -> tuple[str, ...] | str | None:
    """A model's allowed upstream providers: required on OpenRouter, a list
    of provider slugs or "any" in so many words; refused elsewhere (M4)."""
    import urllib.parse

    host = urllib.parse.urlsplit(base_url or "").hostname or ""
    on_openrouter = host == OPENROUTER_HOST or host.endswith("." + OPENROUTER_HOST)
    value = entry.get("upstream")
    if not on_openrouter:
        if value is not None:
            raise ConfigError(
                f"{at}: upstream names OpenRouter's providers; this is not OpenRouter"
            )
        return None
    if value == "any":
        return "any"
    if (
        isinstance(value, list)
        and value
        and all(isinstance(slug, str) and slug.strip() for slug in value)
    ):
        return tuple(value)
    raise ConfigError(
        f'{at}: an OpenRouter model names the upstream providers it allows (upstream = ["slug",'
        f' ...]) or says upstream = "any", got {value!r}'
    )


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
