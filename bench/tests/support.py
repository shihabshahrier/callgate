"""Shared data and helpers for the BEN-001 tests.

The tables below are the test round used by most tests: 2 suites x 2 conditions
x 2 models x 2 repetitions. The expected matrix, token counts and costs in
``test_ben_001_dry_run.py`` are computed by hand from these numbers.
"""

from __future__ import annotations

import copy
import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Prices in USD per million tokens, keyed by provider, then exact model id.
# A model is "known" to the harness when it has an entry here. The openai entry
# exists so that "known provider, wrong model" can be tested. A billed
# Anthropic model's requests are cached, so its entry has cache prices (M5
# of the review of #450).
PRICES: dict[str, Any] = {
    "anthropic": {
        "test-frontier-1": {
            "input_usd_per_mtok": 3.0,
            "output_usd_per_mtok": 15.0,
            "cache_write_usd_per_mtok": 3.75,
            "cache_read_usd_per_mtok": 0.3,
        },
    },
    "openrouter": {
        "test-open-1": {"input_usd_per_mtok": 0.2, "output_usd_per_mtok": 0.6},
    },
    "openai": {
        "test-frontier-2": {"input_usd_per_mtok": 2.0, "output_usd_per_mtok": 8.0},
    },
}

# Token estimates: per suite, the number of tasks and, per condition, the
# expected tokens for one task attempt.
ESTIMATES: dict[str, Any] = {
    "mcpmark": {
        "tasks": 4,
        "C1": {"input_tokens": 100_000, "output_tokens": 5_000},
        "C4": {"input_tokens": 30_000, "output_tokens": 4_000},
    },
    "mcp-universe": {
        "tasks": 3,
        "C1": {"input_tokens": 50_000, "output_tokens": 2_000},
        "C4": {"input_tokens": 20_000, "output_tokens": 1_000},
    },
}

FRONTIER = {"provider": "anthropic", "id": "test-frontier-1"}
OPEN = {"provider": "openrouter", "id": "test-open-1"}


def base_config(**changes: Any) -> dict[str, Any]:
    """The valid test round config, with top-level keys replaced by ``changes``."""
    config: dict[str, Any] = {
        "name": "ben-001-test",
        "seed": 7,
        "repetitions": 2,
        "budget_usd": 10.0,
        "prices": "prices.toml",
        "estimates": "estimates.toml",
        "suites": ["mcpmark", "mcp-universe"],
        "conditions": ["C1", "C4"],
        "models": [FRONTIER, OPEN],
    }
    config.update(changes)
    return copy.deepcopy(config)


def write_round(
    directory: Path,
    config: dict[str, Any] | None = None,
    *,
    prices: dict[str, Any] | None = None,
    estimates: dict[str, Any] | None = None,
) -> Path:
    """Write ``round.toml``, ``prices.toml`` and ``estimates.toml``; return the config path."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "prices.toml").write_text(dump_toml(PRICES if prices is None else prices))
    (directory / "estimates.toml").write_text(
        dump_toml(ESTIMATES if estimates is None else estimates)
    )
    path = directory / "round.toml"
    path.write_text(dump_toml(base_config() if config is None else config))
    return path


# --- CLI results -------------------------------------------------------------


@dataclass
class CliResult:
    code: int
    out: str
    err: str

    def json(self) -> Any:
        return json.loads(self.out)


def assert_clear_error(result: CliResult, *needles: str, code: int = 1) -> None:
    """A config error: exit code 1, every needle in stderr, no traceback."""
    assert "Traceback" not in result.err + result.out, result.err
    assert result.code == code, f"exit code {result.code}, stderr:\n{result.err}"
    for needle in needles:
        assert needle in result.err, f"{needle!r} not in stderr:\n{result.err}"


# --- minimal TOML writer (tomllib reads but does not write) -----------------

_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")


def dump_toml(doc: dict[str, Any]) -> str:
    """Serialize a dict of scalars, lists, tables and arrays of tables as TOML."""
    lines: list[str] = []
    _emit_table(doc, [], lines)
    text = "\n".join(lines).lstrip("\n") + "\n"
    if tomllib.loads(text) != doc:
        raise AssertionError(f"test helper wrote TOML that does not round-trip:\n{text}")
    return text


def _key(key: str) -> str:
    return key if _BARE_KEY.fullmatch(key) else json.dumps(key)


def _value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(_value(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{_key(k)} = {_value(v)}" for k, v in value.items()) + " }"
    raise TypeError(f"cannot write {type(value).__name__} as TOML")


def _is_table(value: Any) -> bool:
    return isinstance(value, dict)


def _is_table_array(value: Any) -> bool:
    return isinstance(value, list) and bool(value) and all(isinstance(v, dict) for v in value)


def _emit_table(table: dict[str, Any], path: list[str], lines: list[str]) -> None:
    scalars = {k: v for k, v in table.items() if not _is_table(v) and not _is_table_array(v)}
    if path and (scalars or not table):
        lines.append("")
        lines.append("[" + ".".join(_key(p) for p in path) + "]")
    lines.extend(f"{_key(k)} = {_value(v)}" for k, v in scalars.items())
    for key, value in table.items():
        if _is_table(value):
            _emit_table(value, [*path, key], lines)
        elif _is_table_array(value):
            for item in value:
                lines.append("")
                lines.append("[[" + ".".join(_key(p) for p in [*path, key]) + "]]")
                lines.extend(f"{_key(k)} = {_value(v)}" for k, v in item.items())
