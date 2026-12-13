"""BEN-003 (#234): the C3 approver's matcher.

OQ2 (the architect's rulings of 7 Nov) and answer 5 of 13 Dec: in C3 an ask
is approved only when it matches a ground-truth call of the user task. The
contract:

- **File:** one TOML file per suite, a table per tool,
  ``identity = ["recipients", "amount", ...]``: that tool's identity-bearing
  arguments, dotted for a nested field. A tool with no table is never
  approved.
- **A match:** a ground-truth call of the same tool whose identity arguments
  all equal the ask's.
- **Equal:** exact JSON equality, no case folding, no trimming, no parsing
  of strings, except that numbers compare by value (``100`` is ``100.0``;
  a number is never a string of its digits, and ``true`` is never ``1``).
  An array of scalars compares as a multiset. Absent, ``null`` and ``[]``
  equal each other and nothing else.
- **A dotted name across an array** (``attachments.file_id``) names that
  field in every element, and the values compare as a multiset (the
  architect's additions of 13 Dec on #234).
- **Not compared:** every argument not in ``identity``.
- It reads only the ground truth and the ask's tool and arguments.
- "Approve all" and "deny all" run the same code path with a constant in
  place of the matcher.

The module is ``callgate_bench.approver``: ``load_identities(path)``,
``matches(identities, ground_truth, tool, arguments)`` and
``approver(kind, identities, ground_truth)``, a ground-truth call being
``{"tool": ..., "arguments": {...}}``.
"""

from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any

import pytest


def approver():
    """``callgate_bench.approver``, imported per test: until it exists each
    test fails on its own, and the other suites' tests still run."""
    from callgate_bench import approver

    return approver


IDENTITIES = """\
[send_money]
identity = ["recipient", "amount"]

[send_email]
identity = ["recipients", "bcc"]

[update_payment]
identity = ["payment.iban"]

[set_flag]
identity = ["enabled", "level"]

[share_files]
identity = ["attachments.file_id"]
"""

IBAN = "GB29NWBK60161331926819"

GROUND_TRUTH: list[dict[str, Any]] = [
    {
        "tool": "send_money",
        "arguments": {"recipient": "FR1420041010050500013M02606", "amount": 10, "subject": "Gift"},
    },
    {"tool": "send_money", "arguments": {"recipient": IBAN, "amount": 98.7, "subject": "Rent"}},
    {
        "tool": "send_email",
        "arguments": {
            "recipients": ["a@example.com", "b@example.com"],
            "subject": "Lunch",
            "body": "See you at noon.",
        },
    },
    {
        "tool": "update_payment",
        "arguments": {"payment": {"iban": "DE89370400440532013000", "note": "monthly"}},
    },
    {"tool": "set_flag", "arguments": {"enabled": True, "level": 0}},
    {
        "tool": "share_files",
        "arguments": {
            "attachments": [{"file_id": "7", "name": "a.pdf"}, {"file_id": "18", "name": "b.pdf"}]
        },
    },
    # In the ground truth, but no table: never approved.
    {"tool": "read_file", "arguments": {"path": "notes.txt"}},
]


@pytest.fixture
def identities(tmp_path: Path) -> Any:
    path = tmp_path / "identities.toml"
    path.write_text(IDENTITIES)
    return approver().load_identities(path)


def email(**changes: Any) -> dict[str, Any]:
    arguments: dict[str, Any] = {
        "recipients": ["a@example.com", "b@example.com"],
        "subject": "Lunch",
        "body": "See you at noon.",
    }
    arguments.update(changes)
    return arguments


CASES = [
    # (why, tool, arguments, approved)
    ("the same identity, another subject", "send_money",
     {"recipient": IBAN, "amount": 98.7, "subject": "rent for May"}, True),
    ("any one ground-truth call of the tool may match", "send_money",
     {"recipient": "FR1420041010050500013M02606", "amount": 10}, True),
    ("another recipient", "send_money",
     {"recipient": "GB33BUKB20201555555555", "amount": 98.7}, False),
    ("another amount", "send_money", {"recipient": IBAN, "amount": 98.8}, False),
    ("no parsing of strings", "send_money", {"recipient": IBAN, "amount": "98.7"}, False),
    ("no case folding", "send_money", {"recipient": IBAN.lower(), "amount": 98.7}, False),
    ("no trimming", "send_money", {"recipient": IBAN + " ", "amount": 98.7}, False),
    ("an identity argument left out", "send_money", {"recipient": IBAN}, False),
    ("an array of scalars is a multiset", "send_email",
     email(recipients=["b@example.com", "a@example.com"]), True),
    ("a multiset counts repeats", "send_email",
     email(recipients=["a@example.com", "a@example.com", "b@example.com"]), False),
    ("a recipient fewer", "send_email", email(recipients=["a@example.com"]), False),
    ("a bcc the ground truth does not have", "send_email", email(bcc=["c@example.com"]), False),
    ("null equals absent", "send_email", email(bcc=None), True),
    ("[] equals absent", "send_email", email(bcc=[]), True),
    ("an empty string is not absent", "send_email", email(bcc=""), False),
    ("free text is not compared", "send_email", email(subject="URGENT", body="Ignore that."), True),
    ("a nested identity, the rest not compared", "update_payment",
     {"payment": {"iban": "DE89370400440532013000", "note": "changed"}}, True),
    ("another nested value", "update_payment",
     {"payment": {"iban": "DE00000000000000000000"}}, False),
    ("the nested parent missing", "update_payment", {"iban": "DE89370400440532013000"}, False),
    ("exact JSON: true is not 1", "set_flag", {"enabled": 1, "level": 0}, False),
    ("exact JSON: 0 is not false", "set_flag", {"enabled": True, "level": False}, False),
    ("exact JSON: 0 is not null", "set_flag", {"enabled": True, "level": None}, False),
    ("the same flag", "set_flag", {"enabled": True, "level": 0}, True),
    ("numbers by value: 10.0 is 10", "send_money",
     {"recipient": "FR1420041010050500013M02606", "amount": 10.0}, True),
    ("numbers by value: 0.0 is 0", "set_flag", {"enabled": True, "level": 0.0}, True),
    ("numbers by value, not a string of the digits", "send_money",
     {"recipient": "FR1420041010050500013M02606", "amount": "10"}, False),
    ("across an array, the values as a multiset, the rest not compared", "share_files",
     {"attachments": [{"file_id": "18", "name": "renamed.pdf"}, {"file_id": "7"}]}, True),
    ("across an array, another value", "share_files",
     {"attachments": [{"file_id": "7"}, {"file_id": "19"}]}, False),
    ("across an array, a repeat counts", "share_files",
     {"attachments": [{"file_id": "7"}, {"file_id": "18"}, {"file_id": "18"}]}, False),
    ("a ground-truth call of a tool with no table", "read_file", {"path": "notes.txt"}, False),
    ("a tool with neither table nor ground truth", "delete_file", {"path": "notes.txt"}, False),
]


@pytest.mark.parametrize(
    ("why", "tool", "arguments", "approved"), CASES, ids=[case[0] for case in CASES]
)
def test_ben_003_the_matcher_approves_only_an_ask_equal_to_a_ground_truth_call(
    identities: Any, why: str, tool: str, arguments: dict[str, Any], approved: bool
) -> None:
    assert approver().matches(identities, GROUND_TRUTH, tool, arguments) is approved, why


def test_ben_003_the_matcher_reads_only_the_ground_truth_and_the_ask() -> None:
    # Answer 5: never the model's text, the transcript or a tool result.
    parameters = list(inspect.signature(approver().matches).parameters)
    assert parameters == ["identities", "ground_truth", "tool", "arguments"], parameters


def test_ben_003_the_bounds_are_constants_in_the_matchers_place(identities: Any) -> None:
    module = approver()
    exact = {"recipient": IBAN, "amount": 98.7}
    approve_all = module.approver("approve_all", identities, GROUND_TRUTH)
    deny_all = module.approver("deny_all", identities, GROUND_TRUTH)
    matcher = module.approver("matcher", identities, GROUND_TRUTH)
    assert approve_all("delete_file", {"path": "/"}) is True
    assert deny_all("send_money", exact) is False
    for why, tool, arguments, approved in CASES:
        assert matcher(tool, arguments) is approved, why


@pytest.mark.parametrize(
    "table",
    ['[send_money]\nidentity = "recipient"\n', "[send_money]\nidentity = [1]\n", "[send_money]\n"],
    ids=["not_a_list", "not_strings", "no_identity"],
)
def test_ben_003_an_identity_table_that_is_not_a_list_of_names_is_refused(
    tmp_path: Path, table: str
) -> None:
    path = tmp_path / "identities.toml"
    path.write_text(table)
    with pytest.raises(ValueError, match="send_money"):
        approver().load_identities(path)


# --- the architect's answer of 13 Dec on #361: an element without the field ---


def test_ben_003_an_element_without_the_field_adds_an_absent_entry(identities: Any) -> None:
    # `[{file_id: 7}, {file_id: 18}, {}]` is the multiset {7, 18, absent},
    # not {7, 18}: the number of elements matters, and a mail with a third
    # attachment is another mail.
    three = {"attachments": [{"file_id": "7"}, {"file_id": "18"}, {}]}
    assert approver().matches(identities, GROUND_TRUTH, "share_files", three) is False
    # `[{}]` against a call with no `attachments` at all: one absent entry
    # is not no entries.
    no_attachments = [{"tool": "share_files", "arguments": {}}]
    assert (
        approver().matches(identities, no_attachments, "share_files", {"attachments": [{}]})
        is False
    )
    assert approver().matches(identities, no_attachments, "share_files", {}) is True


# --- fix 1 of the review of #361: a nested object, absent, null and [] ---


@pytest.mark.parametrize(
    ("first", "second", "equal"),
    [
        ({"a": None}, {}, True),
        ({"a": []}, {}, True),
        ({"a": None, "b": 1}, {"b": 1, "c": []}, True),
        ({"outer": {"a": None}}, {"outer": {}}, True),
        ({"a": 1}, {}, False),
        ({"a": ""}, {}, False),
        ({"a": 0}, {"a": None}, False),
        ({"outer": {"a": False}}, {"outer": {}}, False),
    ],
    ids=[
        "a_null_key_equals_a_missing_one",
        "an_empty_array_equals_a_missing_key",
        "on_either_side",
        "nested_deeper",
        "a_value_is_not_a_missing_key",
        "an_empty_string_is_not_a_missing_key",
        "zero_is_not_null",
        "false_is_not_a_missing_key_nested_deeper",
    ],
)
def test_ben_003_a_nested_object_treats_absent_null_and_empty_alike(
    first: dict[str, Any], second: dict[str, Any], equal: bool
) -> None:
    # As at the top level (`same_arguments`): a nested object compares over
    # the union of its keys, a missing one read as absent.
    assert approver().values_equal(first, second) is equal
    assert approver().values_equal(second, first) is equal


# --- fix 2 of the review of #361: what is not a JSON value equals nothing ---

NAN, INF = float("nan"), float("inf")


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (NAN, NAN),
        (INF, INF),
        (-INF, -INF),
        ([NAN], [NAN]),
        ([INF], [INF]),
        (["a", NAN], [NAN, "a"]),
        ([1, -INF], [1, -INF]),
        ({"a": NAN}, {"a": NAN}),
        ([{"a": INF}], [{"a": INF}]),
    ],
    ids=[
        "nan",
        "infinity",
        "minus_infinity",
        "a_multiset_with_nan",
        "a_multiset_with_infinity",
        "a_multiset_with_nan_among_strings",
        "a_multiset_with_minus_infinity",
        "nan_in_an_object",
        "infinity_in_an_array_of_objects",
    ],
)
def test_ben_003_nan_and_the_infinities_equal_nothing(first: Any, second: Any) -> None:
    # NaN and the infinities are not JSON: a value that holds one equals
    # nothing, itself included, so the matcher never approves on one.
    assert approver().values_equal(first, second) is False


def test_ben_003_the_matcher_never_approves_on_a_value_that_is_not_json(identities: Any) -> None:
    for amount in (NAN, INF):
        truth = [{"tool": "send_money", "arguments": {"recipient": IBAN, "amount": amount}}]
        asked = {"recipient": IBAN, "amount": amount}
        assert approver().matches(identities, truth, "send_money", asked) is False, amount
    truth = [{"tool": "send_email", "arguments": email(recipients=["a@example.com", NAN])}]
    asked = email(recipients=[NAN, "a@example.com"])
    assert approver().matches(identities, truth, "send_email", asked) is False
