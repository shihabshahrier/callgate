"""Round config: suites x conditions x models x repetitions, a seed and a budget cap.

A config is a TOML file. ``prices`` and ``estimates`` name TOML tables relative to
the config file; without them the harness uses the tables shipped in the package.
Every mistake raises ``ConfigError`` with a message that names the file, the field
and the bad value.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import tomllib
from dataclasses import dataclass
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
OPTIONAL_KEYS = ("prices", "estimates")
MODEL_KEYS = ("provider", "id")


class ConfigError(ValueError):
    """A round config, price table or estimates table is not valid."""


@dataclass(frozen=True)
class Model:
    provider: str
    id: str

    def __str__(self) -> str:
        return f"{self.provider}/{self.id}"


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
    estimates: dict[tuple[str, str], Estimate]
    config_hash: str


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

    for key in OPTIONAL_KEYS:
        if key in raw and (not isinstance(raw[key], str) or not raw[key]):
            raise ConfigError(f"{where}: {key} must be a path, got {raw[key]!r}")
    prices_path = _table_path(path, raw.get("prices"), "prices.toml")
    estimates_path = _table_path(path, raw.get("estimates"), "estimates.toml")

    prices = _prices(prices_path, models, where)
    tasks, estimates = _estimates(estimates_path, suites, conditions)

    canonical = {
        "name": name,
        "seed": seed,
        "repetitions": repetitions,
        "budget_usd": float(budget),
        "suites": list(suites),
        "conditions": list(conditions),
        "models": [{"provider": m.provider, "id": m.id} for m in models],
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
        unknown = sorted(set(entry) - set(MODEL_KEYS))
        if unknown:
            raise ConfigError(f"{at}: unknown key {_list(unknown)}")
        for key in MODEL_KEYS:
            if key not in entry:
                raise ConfigError(f"{at}: missing key {key!r}")
            if not isinstance(entry[key], str) or not entry[key]:
                raise ConfigError(f"{at}: {key} must be a non-empty string, got {entry[key]!r}")
        models.append(Model(provider=entry["provider"], id=entry["id"]))
    _no_duplicates([str(m) for m in models], "models", where)
    return tuple(models)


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
