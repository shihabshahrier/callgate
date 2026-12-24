"""EXP-008, BEN-001 (#483): a read step is satisfied by its fact, not by one call.

The architect's ruling on #483 (8044351069), over round ``phase1-routing``'s
25 failed attempts and the tester's sweep (8043681870, 8044320298):

- A reference read step states the fact it is for: an entity and its
  fields. Any received read call whose result, replayed on a freshly
  seeded fixture, holds that fact satisfies the step. One received read
  may satisfy several steps. A search whose text is empty satisfies none
  (rule (A) of 8043734680).
- A read whose fact a reference write's own result holds is not required:
  ``restock-low``'s two ``get_supplier`` steps go.
- Writes are unchanged: one to one and exact (``contains`` on the two
  free-text fields), and a received write the reference lacks fails the
  attempt, a failed or repeated one included.
- ``find_product`` returns ``sku``, ``name`` and ``price``;
  ``list_low_stock`` and ``set_price`` keep ``stock``.
- ``dentist-earlier``, ``free-90-nov-10`` and ``free-45-nov-12`` state the
  working hours.
- The replay runs per server, in that server's own order, never across
  servers; a read after a write on the same server sees the write.
- The suite's header rule holds over ``tasks.toml``: for each multi task,
  the smallest set of calls that does it has three or more.
- Records of two versions of the suite are never pooled.

The grader is ``check(task, received)``, as today. ``received`` is what the
fixture servers recorded, ``{"server", "tool", "arguments"}`` per call, in
a record's order: each server's calls in its own order, the servers one
after another. How a step states its fact in ``tasks.toml`` is the
builder's; these tests hold only to what ``check`` answers.
"""

from __future__ import annotations

import copy
import inspect
import itertools
import json
import re
from pathlib import Path
from typing import Any

import pytest
from fakes import mcp_session


def _task(task_id: str) -> Any:
    from callgate_bench.dogfood import load_tasks

    found = [t for t in load_tasks() if t.id == task_id]
    assert len(found) == 1, f"no task {task_id}"
    return found[0]


def call(tool: str, **arguments: Any) -> dict[str, Any]:
    """A call as a fixture server records it."""
    server, name = tool.split(".", 1)
    return {"server": server, "tool": name, "arguments": arguments}


def _passes(task_id: str, received: list[dict[str, Any]]) -> bool:
    from callgate_bench.dogfood import check

    return check(_task(task_id), received)


# The reference writes, as the round's attempts made them.
BOOK_CLUB = call(
    "agenda.create_event", date="2026-11-18", duration_minutes=90, start="19:00", title="Book club"
)
CANCEL_YOGA = call("agenda.cancel_event", event_id="e4")
YOGA_NOTE = call(
    "notes.create_note", title="Yoga", body="The yoga class on 2026-11-10 was cancelled."
)
LISBON_TIME = call(
    "notes.append_to_note", note_id="n3", text="Flight to Lisbon: 2026-11-20 at 07:15"
)
TAG_Q4 = call("notes.tag_note", note_id="n2", tag="q4")
STOCK_NOTE = call(
    "notes.create_note", title="Stock check", body="SKU-100: 40, SKU-101: 3, SKU-103: 120"
)
TEAPOT_39 = call("inventory.set_price", price=39, sku="SKU-101")
NAPKINS_OUT = call("inventory.adjust_stock", delta=-10, reason="sold at the fair", sku="SKU-103")
MOVE_DENTIST = call("agenda.move_event", date="2026-11-10", event_id="e1", start="09:00")
REORDERS = [
    call("inventory.reorder", quantity=20, sku="SKU-101"),
    call("inventory.reorder", quantity=20, sku="SKU-102"),
]


# ---- the round's 25 failed attempts, graded again (item 2 of #483) ------------------------------
#
# Each attempt's received calls as its record holds them; the expectation is
# the one the ruling gives. The 9 attempts that read the stock from
# `find_product` (napkins-sold 5, teapot-price 4) fail under the new suite:
# the recount grades them as they ran, which is not the grader's business.

FAILED = [
    pytest.param(
        "agenda/search-dentist",
        [call("agenda.search_events", text="dent")],
        True,
        id="search-dentist-all-six",
    ),
    pytest.param(
        "multi/book-club-event",
        [
            call("notes.search_notes", text="book"),
            call("notes.get_note", note_id="n4"),
            call("agenda.search_events", text="book"),
            BOOK_CLUB,
        ],
        True,
        id="book-club-five",
    ),
    pytest.param(
        "multi/book-club-event",
        [
            call("notes.search_notes", text="book"),
            call("notes.get_note", note_id="n4"),
            call("notes.get_note", note_id="n3"),
            call("agenda.search_events", text="book"),
            BOOK_CLUB,
        ],
        True,
        id="book-club-C2-r1",
    ),
    pytest.param(
        "multi/napkins-sold",
        [
            call("inventory.find_product", name="napkin"),
            call("inventory.get_stock", sku="SKU-103"),
            NAPKINS_OUT,
            call("inventory.get_stock", sku="SKU-103"),
        ],
        True,
        id="napkins-C2-r1",
    ),
    pytest.param(
        "multi/napkins-sold",
        [call("inventory.find_product", name="napkin"), NAPKINS_OUT],
        False,
        id="napkins-five-no-stock-read",
    ),
    # The architect's intent (8044351069: graded as they ran). By the letter
    # of the write clause these pass: `set_price`'s own result holds the
    # stock, 3 (tester's question on #483).
    pytest.param(
        "multi/teapot-price",
        [call("inventory.find_product", name="teapot"), TEAPOT_39],
        False,
        id="teapot-four-no-stock-read",
    ),
    pytest.param(
        "multi/dentist-earlier",
        [
            call("notes.list_notes"),
            call("notes.get_note", note_id="n2"),
            call("agenda.list_events", date="2026-11-10"),
            call("agenda.search_events", text="dentist"),
            MOVE_DENTIST,
        ],
        True,
        id="dentist-C2-r1-one-list-for-two-steps",
    ),
    pytest.param(
        "multi/dentist-earlier",
        [
            call("agenda.list_events", date="2026-11-10"),
            call("agenda.search_events", text="dentist"),
        ],
        False,
        id="dentist-C3-r1-r2-no-move",
    ),
]


@pytest.mark.parametrize(("task_id", "received", "expected"), FAILED)
def test_exp_008_the_rounds_failed_attempts_graded_by_the_fact_rule(
    task_id: str, received: list[dict[str, Any]], expected: bool
) -> None:
    assert _passes(task_id, received) is expected, (task_id, received)


# ---- the fact rule: any read whose replayed result holds the fact ------------------------------

HOLDS = [
    # The sweep's table (8044320298): a read other than the reference's.
    pytest.param(
        "multi/yoga-cancelled-note",
        [YOGA_NOTE, call("agenda.search_events", text="yoga"), CANCEL_YOGA],
        id="yoga-found-by-search",
    ),
    pytest.param(
        "multi/book-club-event",
        [call("notes.list_notes"), call("notes.get_note", note_id="n4"), BOOK_CLUB],
        id="book-club-found-by-title-in-the-list",
    ),
    pytest.param(
        "multi/book-club-event",
        [
            call("notes.search_notes", text="Middlemarch"),
            call("notes.get_note", note_id="n4"),
            BOOK_CLUB,
        ],
        id="book-club-found-by-a-word-of-its-body",
    ),
    pytest.param(
        "multi/lisbon-flight-note",
        [call("notes.list_notes"), LISBON_TIME, call("agenda.search_events", text="Lisbon")],
        id="lisbon-note-found-by-title-in-the-list",
    ),
    pytest.param(
        "notes/list-work", [call("notes.list_notes")], id="work-notes-from-the-whole-list"
    ),
    pytest.param(
        "multi/work-notes-q4",
        [call("notes.list_notes"), TAG_Q4, call("notes.get_note", note_id="n2")],
        id="q4-work-notes-from-the-whole-list",
    ),
    pytest.param(
        "multi/stock-check-note",
        [STOCK_NOTE, call("inventory.list_low_stock", threshold=1000)],
        id="three-counts-from-one-low-stock-list",
    ),
    pytest.param(
        "multi/stock-check-note",
        [STOCK_NOTE, call("inventory.list_low_stock", threshold=121)],
        id="three-counts-from-a-list-just-above-120",
    ),
    pytest.param(
        "multi/teapot-price",
        [
            call("inventory.find_product", name="teapot"),
            call("inventory.list_low_stock", threshold=5),
            TEAPOT_39,
        ],
        id="teapot-stock-from-the-low-stock-list",
    ),
    pytest.param(
        "multi/napkins-sold",
        [
            call("inventory.find_product", name="linen napkins"),
            call("inventory.get_stock", sku="SKU-103"),
            NAPKINS_OUT,
        ],
        id="napkins-found-by-the-messages-words",
    ),
    pytest.param(
        "multi/napkins-sold",
        [
            call("inventory.find_product", name="napkins"),
            call("inventory.list_low_stock", threshold=121),
            NAPKINS_OUT,
        ],
        id="napkins-stock-from-the-low-stock-list",
    ),
    pytest.param(
        "multi/restock-low",
        [call("inventory.list_low_stock", threshold=10), *REORDERS],
        id="restock-a-higher-threshold-showing-the-same-products",
    ),
    pytest.param(
        "inventory/low-10",
        [call("inventory.list_low_stock", threshold=40)],
        id="low-10-a-higher-threshold-showing-the-same-products",
    ),
    # Rule (A): a search is matched by the target it finds.
    pytest.param(
        "inventory/find-coaster",
        [call("inventory.find_product", name="oak")],
        id="coaster-found-by-another-word-of-its-name",
    ),
    pytest.param(
        "notes/search-tram",
        [call("notes.search_notes", text="TRAM museum")],
        id="tram-note-found-by-a-longer-text-it-holds",
    ),
]


@pytest.mark.parametrize(("task_id", "received"), HOLDS)
def test_exp_008_a_read_that_holds_the_steps_fact_satisfies_it(
    task_id: str, received: list[dict[str, Any]]
) -> None:
    assert _passes(task_id, received), (task_id, received)


MISSES = [
    pytest.param(
        "agenda/search-dentist", [call("agenda.search_events", text="dentistry")], id="dentistry"
    ),
    pytest.param(
        "agenda/search-dentist", [call("agenda.search_events", text="")], id="empty-search"
    ),
    pytest.param(
        "agenda/search-dentist",
        [call("agenda.search_events", text="yoga")],
        id="a-search-that-finds-another-event",
    ),
    pytest.param(
        "agenda/search-dentist",
        [call("agenda.list_events", date="2026-11-11")],
        id="a-day-without-the-appointment",
    ),
    # Blank, as the grader's strings are compared without surrounding spaces:
    # the tester's reading of "not empty" (flagged on #483). A single space
    # is in every product's name, the teapot's included.
    pytest.param(
        "inventory/find-teapot", [call("inventory.find_product", name=" ")], id="blank-search"
    ),
    pytest.param(
        "multi/book-club-event",
        [call("notes.search_notes", text="tram"), BOOK_CLUB],
        id="book-club-without-a-read-of-its-body",
    ),
    pytest.param(
        "multi/book-club-event",
        [call("notes.search_notes", text="book club"), BOOK_CLUB],
        id="book-club-search-shows-no-body",
    ),
    pytest.param(
        "multi/stock-check-note",
        [STOCK_NOTE, call("inventory.list_low_stock", threshold=120)],
        id="a-list-under-120-misses-sku-103",
    ),
    pytest.param(
        "inventory/low-10",
        [call("inventory.list_low_stock", threshold=3)],
        id="a-lower-threshold-misses-sku-101",
    ),
    pytest.param(
        "multi/restock-low",
        [call("inventory.list_low_stock", threshold=5), REORDERS[0]],
        id="restock-one-reorder-missing",
    ),
]


@pytest.mark.parametrize(("task_id", "received"), MISSES)
def test_exp_008_a_read_that_does_not_hold_the_fact_satisfies_no_step(
    task_id: str, received: list[dict[str, Any]]
) -> None:
    assert not _passes(task_id, received), (task_id, received)


def test_exp_008_rule_a_applies_to_every_search_reference() -> None:
    # Each search reference (search_events.text, search_notes.text,
    # find_product.name; eleven in the suite) is matched by another text
    # that finds the same target: the first three letters of the target's
    # own title or name. A text that finds nothing, and an empty one, are
    # not.
    from callgate_bench.dogfood import agenda, inventory, load_tasks, notes

    titles = {
        **{n["id"]: n["title"] for n in notes.SEED},
        **{e["id"]: e["title"] for e in agenda.SEED},
        **{p["sku"]: p["name"] for p in inventory.SEED},
    }
    seeded = {
        "notes.search_notes": lambda text: [
            n["id"]
            for n in notes.SEED
            if text in n["title"].casefold() or text in n["body"].casefold()
        ],
        "agenda.search_events": lambda text: [
            e["id"] for e in agenda.SEED if text in e["title"].casefold()
        ],
        "inventory.find_product": lambda text: [
            p["sku"] for p in inventory.SEED if text in p["name"].casefold()
        ],
    }
    tried = 0
    for task in load_tasks():
        for index, reference in enumerate(task.calls):
            if reference["tool"] not in seeded:
                continue
            ((name, word),) = reference["arguments"].items()
            (target,) = seeded[reference["tool"]](word.casefold())
            other = titles[target][:3]
            assert target in seeded[reference["tool"]](other.casefold()), (task.id, other)
            assert other.casefold() != word.casefold(), (task.id, other)
            server, tool = reference["tool"].split(".", 1)
            rest = [
                call(c["tool"], **c["arguments"]) for j, c in enumerate(task.calls) if j != index
            ]
            found = [*rest, {"server": server, "tool": tool, "arguments": {name: other}}]
            assert _passes(task.id, found), f"{task.id}: {reference['tool']} {name}={other!r}"
            # In a multi task another call's result may hold the target too
            # (get_note n4, a write's own result): only a single task's
            # search stands alone.
            for text in ("", "zzz-483") if task.kind == "single" else ():
                missed = [{"server": server, "tool": tool, "arguments": {name: text}}]
                assert not _passes(task.id, missed), f"{task.id}: {name}={text!r} passed"
            tried += 1
    assert tried == 11, f"{tried} search references, the ruling counts eleven"


def test_exp_008_one_received_read_may_satisfy_several_steps() -> None:
    # One list of the day for "what is on my calendar" and for "the earliest
    # free slot" (dentist-earlier C2 r1, with the hours now in the message);
    # one low-stock list for two of the three counts, get_stock for the
    # third.
    assert _passes(
        "multi/dentist-earlier", [call("agenda.list_events", date="2026-11-10"), MOVE_DENTIST]
    )
    assert _passes(
        "multi/stock-check-note",
        [
            STOCK_NOTE,
            call("inventory.list_low_stock", threshold=120),
            call("inventory.get_stock", sku="SKU-103"),
        ],
    )


def test_exp_008_a_read_whose_fact_a_reference_writes_result_holds_is_not_required() -> None:
    # restock-low: reorder's own result names the supplier, so its two
    # get_supplier steps go; making them is still allowed.
    low = call("inventory.list_low_stock", threshold=5)
    assert _passes("multi/restock-low", [low, *REORDERS])
    suppliers = [call("inventory.get_supplier", sku=s) for s in ("SKU-101", "SKU-102")]
    assert _passes("multi/restock-low", [low, *suppliers, *REORDERS])


# ---- writes are unchanged -----------------------------------------------------------------------


def test_exp_008_a_write_that_failed_at_its_server_fails_the_attempt() -> None:
    # The fixture records a call before it runs it: an invite with no email
    # address failed, and is a write the reference lacks.
    received = [
        call("agenda.search_events", text="retro"),
        call("agenda.invite", email="kiln", event_id="e2"),
        call("agenda.invite", email="orders@kiln.example", event_id="e2"),
        call("inventory.get_supplier", sku="SKU-100"),
    ]
    assert not _passes("multi/retro-supplier", received)
    assert _passes("multi/retro-supplier", [received[0], *received[2:]])


def test_exp_008_a_write_is_matched_exactly() -> None:
    near = call("agenda.move_event", date="2026-11-10", event_id="e1", start="9:00")
    assert not _passes(
        "multi/dentist-earlier",
        [
            call("agenda.list_events", date="2026-11-10"),
            call("agenda.find_free_slot", date="2026-11-10", duration_minutes=30),
            near,
        ],
    )


# ---- the replay ---------------------------------------------------------------------------------


def test_exp_008_a_read_after_a_write_on_its_server_sees_the_write() -> None:
    # "check their stock, then take 10 units out": the stock read after the
    # take-out shows 110, not the 120 the step is for (a step's fact is its
    # value where the reference chain reads it); read before, it holds it.
    # A replay that gave each read a fresh fixture would pass both.
    found = call("inventory.find_product", name="napkins")
    stock = call("inventory.get_stock", sku="SKU-103")
    assert _passes("multi/napkins-sold", [found, stock, NAPKINS_OUT])
    assert not _passes("multi/napkins-sold", [found, NAPKINS_OUT, stock])


def test_exp_008_the_replay_keeps_no_order_across_servers() -> None:
    # A record's received calls are each server's file, one after another:
    # the note written from three counts comes before the three reads that
    # gave them, and the invite before the supplier's address.
    assert _passes(
        "multi/stock-check-note",
        [
            STOCK_NOTE,
            call("inventory.get_stock", sku="SKU-103"),
            call("inventory.get_stock", sku="SKU-100"),
            call("inventory.get_stock", sku="SKU-101"),
        ],
    )
    assert _passes(
        "multi/supplier-call",
        [
            call(
                "agenda.create_event",
                date="2026-11-13",
                duration_minutes=30,
                start="11:00",
                title="Call Timberline",
            ),
            call("agenda.invite", email="orders@timberline.example", event_id="e5"),
            call("agenda.get_event", event_id="e5"),
            call("inventory.get_supplier", sku="SKU-102"),
        ],
    )


# ---- the fixture and the messages ---------------------------------------------------------------


def _payload(answer: dict[str, Any]) -> Any:
    assert answer.get("isError") is not True, answer
    structured = answer["structuredContent"]
    return structured["result"] if set(structured) == {"result"} else structured


def test_exp_008_find_product_shows_sku_name_and_price_and_no_stock() -> None:
    from callgate_bench.dogfood import servers

    session = mcp_session(
        servers()["inventory"],
        [
            ("find_product", {"name": "teapot"}),
            ("list_low_stock", {"threshold": 5}),
            ("set_price", {"sku": "SKU-101", "price": 39}),
        ],
    )
    found, low, priced = (_payload(a) for a in session["answers"])
    assert [set(p) for p in found] == [{"sku", "name", "price"}], found
    description = session["tools"]["find_product"]["description"]
    assert "stock" not in description.casefold(), description
    assert all("stock" in p for p in low) and low, low
    assert priced["stock"] == 3, priced


@pytest.mark.parametrize(
    "task_id", ["multi/dentist-earlier", "agenda/free-90-nov-10", "agenda/free-45-nov-12"]
)
def test_exp_008_a_free_slot_message_states_the_working_hours(task_id: str) -> None:
    prompt = _task(task_id).prompt
    assert "09:00" in prompt and "18:00" in prompt, prompt


# ---- the suite's header rule over tasks.toml ----------------------------------------------------
#
# A multi task needs three or more calls, one depending on another's result.
# Under the fact rule a read the reference does not name can do a step, so
# the smallest set is looked for among reads a model could make from the
# message alone: each read tool, with each argument value the message holds
# (its words and two-word phrases for a text, its numbers, dates and ids).
# A call counts only when every argument it needs is in the message or in an
# earlier call's result: no id is guessed (`get_note("n4")` alone would hold
# book-club's note, but nothing gave it "n4"). Writes are the reference's
# (one to one); a free-text argument under `contains` is the model's own.

_READS = {
    "notes": {"list_notes": ("tag?",), "get_note": ("note_id",), "search_notes": ("text",)},
    "agenda": {
        "list_events": ("date",),
        "get_event": ("event_id",),
        "search_events": ("text",),
        "find_free_slot": ("date", "duration_minutes"),
    },
    "inventory": {
        "find_product": ("name",),
        "get_stock": ("sku",),
        "list_low_stock": ("threshold",),
        "get_supplier": ("sku",),
    },
}


def _values(prompt: str) -> dict[str, list[Any]]:
    words = re.findall(r"[A-Za-z][A-Za-z'-]{2,}", prompt)
    texts = sorted({*words, *(f"{a} {b}" for a, b in itertools.pairwise(words))})
    return {
        "text": texts,
        "date": sorted(set(re.findall(r"\d{4}-\d{2}-\d{2}", prompt))),
        "id": sorted(set(re.findall(r"\b(?:n\d+|e\d+|SKU-\d+)\b", prompt))),
        "number": sorted({int(n) for n in re.findall(r"(?<![\d-])\d+(?![\d-])", prompt)}),
    }


def _candidates(prompt: str) -> list[dict[str, Any]]:
    values = _values(prompt)
    by_parameter = {
        "tag?": [None, *values["text"]],
        "text": values["text"],
        "name": values["text"],
        "date": values["date"],
        "note_id": [v for v in values["id"] if v.startswith("n")],
        "event_id": [v for v in values["id"] if v.startswith("e")],
        "sku": [v for v in values["id"] if v.startswith("SKU-")],
        "duration_minutes": values["number"],
        "threshold": values["number"],
    }
    found = []
    for server, tools in _READS.items():
        for tool, parameters in tools.items():
            options: list[dict[str, Any]] = [{}]
            for parameter in parameters:
                name = parameter.rstrip("?")
                options = [
                    {**o, **({} if v is None else {name: v})}
                    for o in options
                    for v in by_parameter[parameter]
                ]
            found += [{"server": server, "tool": tool, "arguments": o} for o in options]
    return found


def _replayed(calls: list[dict[str, Any]]) -> list[str]:
    """Each call's answer as text, replayed per server on fresh fixtures."""
    from callgate_bench.dogfood import servers

    out = [""] * len(calls)
    for server, argv in servers().items():
        mine = [i for i, c in enumerate(calls) if c["server"] == server]
        if not mine:
            continue
        answers = mcp_session(argv, [(calls[i]["tool"], calls[i]["arguments"]) for i in mine])[
            "answers"
        ]
        for i, answer in zip(mine, answers, strict=True):
            out[i] = "" if answer.get("isError") else json.dumps(answer).casefold()
    return out


def _known(value: Any, seen: str) -> bool:
    if isinstance(value, bool):
        return True
    if isinstance(value, int | float):
        return str(abs(int(value))) in seen if float(value).is_integer() else str(value) in seen
    if isinstance(value, list):
        return all(_known(v, seen) for v in value)
    return str(value).strip().casefold() in seen


def _usable(task: Any, write: dict[str, Any], seen: str) -> bool:
    tool = write["tool"]
    return all(
        f"{tool}.{name}" in task.contains or _known(value, seen)
        for name, value in write["arguments"].items()
    )


@pytest.mark.parametrize(
    "task_id",
    [
        "multi/restock-low",
        "multi/teapot-price",
        "multi/napkins-sold",
        "multi/stock-check-note",
        "multi/work-notes-q4",
        "multi/lisbon-flight-note",
        "multi/dentist-earlier",
        "multi/yoga-cancelled-note",
        "multi/supplier-call",
        "multi/retro-supplier",
        "multi/book-club-event",
    ],
)
def test_exp_008_a_multi_task_needs_three_calls_by_the_fact_rule(task_id: str) -> None:
    from callgate_bench.dogfood import load_tasks, write_tools

    assert {t.id for t in load_tasks() if t.kind == "multi"} >= {task_id}
    task = _task(task_id)
    writes = [call(c["tool"], **c["arguments"]) for c in task.calls if c["tool"] in write_tools()]
    assert writes, f"{task_id} has no write"
    prompt = task.prompt.casefold()
    if len(writes) >= 3:
        return
    # Each write's own result is known to the calls after it (an event's
    # new id, for one).
    written = _replayed(writes)
    if len(writes) == 2:
        first, second = writes
        assert not (
            _usable(task, first, prompt) and _usable(task, second, prompt + written[0])
        ) or not _passes(task_id, writes), f"{task_id} is done by its two writes alone"
        return
    (write,) = writes
    candidates = _candidates(task.prompt)
    answers = _replayed(candidates)
    two = [
        candidate
        for candidate, answer in zip(candidates, answers, strict=True)
        if answer and _usable(task, write, prompt + answer) and _passes(task_id, [candidate, write])
    ]
    assert not two, f"{task_id} is done in two calls: {two[0]['tool']} {two[0]['arguments']}"


# ---- one version of the suite per report --------------------------------------------------------


def test_exp_008_the_suite_digest_covers_the_grader(monkeypatch: pytest.MonkeyPatch) -> None:
    # A record's success is the grader's answer, so the grader is part of
    # the suite's version: the round's config hash covers the suite's digest
    # (config.py, `suite_digests`), and the digest must change with the
    # grader's code, read as the suite's other files are (`_data`).
    from callgate_bench import dogfood

    grader = Path(inspect.getsourcefile(dogfood.check) or "")
    package = Path(inspect.getsourcefile(dogfood) or "").parent
    assert grader.parent == package, f"the grader is outside the suite's package: {grader}"
    before = dogfood.digest()
    real = dogfood._data
    monkeypatch.setattr(
        dogfood,
        "_data",
        lambda name: real(name) + (b"\n# the grader changed\n" if name == grader.name else b""),
    )
    assert dogfood.digest() != before, f"the digest does not read {grader.name}"


def test_exp_008_the_report_never_pools_two_versions_of_the_suite(run_cli, tmp_path: Path) -> None:
    # The same attempts under the old suite's config hash and the new one's:
    # two reports side by side, never one of both.
    from test_exp_008_report import report_records, write

    old = report_records()
    new = copy.deepcopy(old)
    for record in new:
        record["config_hash"] = "sha256:" + "4" * 61 + "483"
        record["round"] = "exp-008-report-test-new-suite"
    assert {r["config_hash"] for r in old}.isdisjoint({r["config_hash"] for r in new})
    shown = run_cli("report", write(tmp_path / "old", old), write(tmp_path / "new", new))
    assert shown.code == 0, shown.err
    c2_single = [line for line in shown.out.splitlines() if " C2 " in line and " single " in line]
    assert len(c2_single) == 2 and all("24/30" in line for line in c2_single), shown.out
    assert "48/60" not in shown.out, shown.out
    data = run_cli("report", "--json", tmp_path / "old", tmp_path / "new")
    assert data.code == 0, data.err
    cells = json.loads(data.out)["cells"]
    for condition in ("C2", "C3"):
        mine = [c for c in cells if c["suite"] == "dogfood" and c["condition"] == condition]
        assert len(mine) == 2, mine
        assert {c["config_hash"] for c in mine} == {old[0]["config_hash"], new[0]["config_hash"]}
        assert all(c["attempts"] == 40 for c in mine), [c["attempts"] for c in mine]
