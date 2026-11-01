"""Results format: one JSON line per task attempt, validated against a schema."""

from os import PathLike
from typing import Any


class ResultValidationError(ValueError):
    """A result record does not match the results schema."""


def result_schema() -> dict[str, Any]:
    """Return the JSON Schema (draft 2020-12) for one result record."""
    raise NotImplementedError("BEN-001: results schema")


def validate_record(record: dict[str, Any]) -> None:
    """Raise ``ResultValidationError`` if ``record`` is not a valid result record."""
    raise NotImplementedError("BEN-001: validate result record")


def append_result(path: str | PathLike[str], record: dict[str, Any]) -> None:
    """Validate ``record`` and append it to the JSON Lines file at ``path``."""
    raise NotImplementedError("BEN-001: append result record")
