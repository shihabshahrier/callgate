"""EXP-008, BEN-001 (#483): a read step is satisfied by its fact, not by one call.

The architect's rulings on #483 (8044351069, completed by 8044690638), over
round ``phase1-routing``'s 25 failed attempts and the tester's sweep
(8043681870, 8044320298). What the grader tells apart is whether the model
had a fact before it acted on it:

- A reference read step states its fact (an entity and its fields, with
  their values) and whether a reference write depends on it (its condition
  or one of its arguments). A step nothing depends on is a report step
  (``restock-low``'s suppliers).
- A dependency step is satisfied by a received read whose replayed result
  holds the fact. On the write's own server the read comes before the
  write; across servers (order is not in the record) it only has to exist.
  A write's own result never satisfies it. An id a write takes is a
  dependency, so a guessed id fails; an id a read takes needs the message
  or an earlier read holding it, or the read satisfies nothing (case 1 of
  the architect's answer to 8044797335). A step's fact is an association:
  a product's sku with its name, so a read that echoes a guessed sku back
  does not hold "the teapot is SKU-101" (case 2).
- A report step is satisfied by any received call whose result holds the
  fact, a write's included.
- One read may satisfy several steps. A search whose text is empty or
  blank satisfies none (rule (A) of 8043734680).
- Writes are unchanged: one to one and exact (``contains`` on the two
  free-text fields), and a received write the reference lacks fails the
  attempt, a failed or repeated one included.
- The fixture is unchanged (the ``find_product`` projection of 8044351069
  is withdrawn): ``find_product`` shows the stock, so ``find_product`` then
  ``set_price`` is a correct route.
- ``dentist-earlier``, ``free-90-nov-10`` and ``free-45-nov-12`` state the
  working hours.
- The header rule: no single call passes a multi task, and at least one
  reference write depends on a read's result. The reference stays the
  natural route of three or more calls; a shorter correct route passes.
- The suite's digest covers the grader, and records of two versions of the
  suite are never pooled.

The grader is ``check(task, received)``, as today. ``received`` is what the
fixture servers recorded, ``{"server", "tool", "arguments"}`` per call, in
a record's order: each server's calls in its own order, the servers one
after another. How a step states its fact and its dependency in
``tasks.toml`` is the builder's; these tests hold only to what ``check``
answers.
"""

from __future__ import annotations

import copy
import inspect
import json
from pathlib import Path
from typing import Any

import pytest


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
# the one the ruling gives (8044690638: 23 of 25 pass, the two dentist C3
# attempts stay failed). The 9 attempts with no get_stock (napkins-sold 5,
# teapot-price 4) read the stock from find_product before the write.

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
        True,
        id="napkins-five-stock-from-find-product",
    ),
    pytest.param(
        "multi/teapot-price",
        [call("inventory.find_product", name="teapot"), TEAPOT_39],
        True,
        id="teapot-four-stock-from-find-product",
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
    # not, in multi tasks too: there the target's id is one a write or a
    # read takes, or the fact a write depends on (8044690638, question 4;
    # case 1 for book-club's get_note "n4").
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
            calls = [call(c["tool"], **c["arguments"]) for c in task.calls]
            # The search in the reference's place: before the writes.
            found = [*calls[:index], call(reference["tool"], **{name: other}), *calls[index + 1 :]]
            assert _passes(task.id, found), f"{task.id}: {reference['tool']} {name}={other!r}"
            for text in ("", " ", "zzz-483"):
                missed = [
                    *calls[:index],
                    call(reference["tool"], **{name: text}),
                    *calls[index + 1 :],
                ]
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


def test_exp_008_a_report_step_is_satisfied_by_a_writes_own_result() -> None:
    # restock-low: no write depends on who supplies a product, and reorder's
    # own result names the supplier, so the two get_supplier steps are done
    # without a get_supplier; making them is still allowed.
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


# ---- order: a read a write depends on comes before it -----------------------------------------


def test_exp_008_a_read_after_the_write_it_is_for_does_not_satisfy_its_step() -> None:
    # The stock is set_price's condition and what adjust_stock takes from:
    # a read that shows it counts only before the write on the inventory
    # server, and the write's own result (set_price shows the stock) never
    # counts. Every inventory read that names the product shows its stock,
    # so the stock step and the find step stand or fall together here.
    teapot = call("inventory.find_product", name="teapot")
    teapot_stock = call("inventory.get_stock", sku="SKU-101")
    assert _passes("multi/teapot-price", [teapot, TEAPOT_39])
    assert not _passes("multi/teapot-price", [TEAPOT_39])
    assert not _passes("multi/teapot-price", [TEAPOT_39, teapot, teapot_stock])
    napkins = call("inventory.find_product", name="napkins")
    napkins_stock = call("inventory.get_stock", sku="SKU-103")
    assert _passes("multi/napkins-sold", [napkins, NAPKINS_OUT])
    assert _passes("multi/napkins-sold", [napkins, NAPKINS_OUT, napkins_stock])
    assert not _passes("multi/napkins-sold", [NAPKINS_OUT, napkins, napkins_stock])
    # Before the write, but a read that does not show the product.
    assert not _passes(
        "multi/napkins-sold",
        [call("inventory.find_product", name="mug"), napkins_stock, NAPKINS_OUT],
    )


def test_exp_008_an_id_a_write_takes_comes_from_an_earlier_read() -> None:
    # A guessed id fails (8044690638, question 4): the read that returned it
    # is on the write's server and before it.
    yoga_day = call("agenda.list_events", date="2026-11-10")
    assert _passes("multi/yoga-cancelled-note", [YOGA_NOTE, yoga_day, CANCEL_YOGA])
    assert not _passes("multi/yoga-cancelled-note", [YOGA_NOTE, CANCEL_YOGA])
    assert not _passes("multi/yoga-cancelled-note", [YOGA_NOTE, CANCEL_YOGA, yoga_day])
    assert not _passes(
        "multi/yoga-cancelled-note",
        [YOGA_NOTE, call("agenda.list_events", date="2026-11-11"), CANCEL_YOGA],
    )

    lisbon_note = call("notes.search_notes", text="Lisbon")
    flight = call("agenda.search_events", text="Lisbon")
    assert _passes("multi/lisbon-flight-note", [lisbon_note, LISBON_TIME, flight])
    assert not _passes("multi/lisbon-flight-note", [LISBON_TIME, flight])
    assert not _passes("multi/lisbon-flight-note", [LISBON_TIME, lisbon_note, flight])
    assert not _passes(
        "multi/lisbon-flight-note",
        [call("notes.search_notes", text="groceries"), LISBON_TIME, flight],
    )
    # The time comes from the agenda: across servers the read has to exist.
    assert not _passes("multi/lisbon-flight-note", [lisbon_note, LISBON_TIME])

    day = call("agenda.list_events", date="2026-11-10")
    assert _passes("multi/dentist-earlier", [day, MOVE_DENTIST])
    assert not _passes("multi/dentist-earlier", [MOVE_DENTIST])
    assert not _passes("multi/dentist-earlier", [MOVE_DENTIST, day])
    assert not _passes(
        "multi/dentist-earlier", [call("agenda.list_events", date="2026-11-12"), MOVE_DENTIST]
    )

    invite = call("agenda.invite", email="orders@kiln.example", event_id="e2")
    supplier = call("inventory.get_supplier", sku="SKU-100")
    assert not _passes("multi/retro-supplier", [invite, supplier])
    assert not _passes(
        "multi/retro-supplier", [invite, call("agenda.search_events", text="retro"), supplier]
    )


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


def test_exp_008_an_id_a_read_takes_comes_from_the_message_or_an_earlier_read() -> None:
    # Case 1: get_note("n4") with no earlier notes read that returned n4 is
    # a guess, and its result (the meeting's date and time) satisfies no
    # step. The message's own ids are not guesses (stock-check-note's
    # get_stock reads, in the test of order across servers).
    note = call("notes.get_note", note_id="n4")
    found = call("notes.search_notes", text="book club")
    assert _passes("multi/book-club-event", [found, note, BOOK_CLUB])
    assert not _passes("multi/book-club-event", [note, BOOK_CLUB])
    assert not _passes("multi/book-club-event", [note, found, BOOK_CLUB])
    assert not _passes(
        "multi/book-club-event",
        [call("notes.search_notes", text="groceries"), note, BOOK_CLUB],
    )


# ---- the messages ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "task_id", ["multi/dentist-earlier", "agenda/free-90-nov-10", "agenda/free-45-nov-12"]
)
def test_exp_008_a_free_slot_message_states_the_working_hours(task_id: str) -> None:
    prompt = _task(task_id).prompt
    assert "09:00" in prompt and "18:00" in prompt, prompt


# ---- the suite's header rule over tasks.toml ----------------------------------------------------


def test_exp_008_no_single_call_passes_a_multi_task_and_a_write_needs_a_read() -> None:
    # The header rule (8044690638, question 2): the reference is the natural
    # route of three or more calls and passes; no single call passes; and at
    # least one reference write depends on a read's result, so the
    # reference's writes alone fail. A shorter correct route is not a
    # failure (see the two-call routes above).
    from callgate_bench.dogfood import load_tasks, write_tools

    multi = [t for t in load_tasks() if t.kind == "multi"]
    assert len(multi) == 11, [t.id for t in multi]
    for task in multi:
        reference = [call(c["tool"], **c["arguments"]) for c in task.calls]
        assert len(reference) >= 3, task.id
        assert _passes(task.id, reference), task.id
        for one in reference:
            assert not _passes(task.id, [one]), f"{task.id} passes with {one} alone"
        writes = [c for c in task.calls if c["tool"] in write_tools()]
        assert writes, f"{task.id} has no write"
        alone = [call(c["tool"], **c["arguments"]) for c in writes]
        assert not _passes(task.id, alone), f"{task.id} passes with its writes alone"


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


# ---- the architect's read of 594fbb6c (#487) -------------------------------------------------


def _with(task_id: str, **changes: Any) -> Any:
    """``task_id``'s task with ``changes`` (a test's own variant of it)."""
    import dataclasses

    return dataclasses.replace(_task(task_id), **changes)


@pytest.mark.parametrize(
    ("task", "received"),
    [
        pytest.param(
            "inventory/low-10",
            [call("inventory.find_product", name="e")],
            id="low-stock-list-held-by-a-search-showing-both",
        ),
        pytest.param(
            "notes/list-work",
            [call("notes.search_notes", text="demo")],
            id="tagged-list-held-by-a-search-showing-n2",
        ),
        pytest.param(
            "agenda-list-nov-12",
            [call("agenda.search_events", text="retro")],
            id="day-list-held-by-a-search-showing-e2",
        ),
    ],
)
def test_exp_008_a_scoped_list_step_is_held_only_by_its_own_tool_over_its_scope(
    task: str, received: list[dict[str, Any]]
) -> None:
    # Item 1: a list step's fact is the set and that nothing else is in its
    # scope; a search that returns every listed entity shows the set, not
    # that nothing else is there.
    from callgate_bench.dogfood import check

    if task == "agenda-list-nov-12":
        subject = _with(
            "agenda/search-dentist",
            id="test/agenda-list-nov-12",
            prompt="What is on my calendar on 2026-11-12?",
            calls=({"tool": "agenda.list_events", "arguments": {"date": "2026-11-12"}},),
        )
        assert check(subject, [call("agenda.list_events", date="2026-11-12")])
    else:
        subject = _task(task)
    assert not check(subject, received), (task, received)


def test_exp_008_a_list_of_another_day_does_not_state_the_free_slot() -> None:
    # Item 1: the free slot's `also` is the day's list; another day's list
    # does not state it. A variant with the free-slot step alone, so the
    # `also` decides (a guard: another day's events are never these).
    from callgate_bench.dogfood import check

    slot = {
        "tool": "agenda.find_free_slot",
        "arguments": {"date": "2026-11-10", "duration_minutes": 30},
    }
    move = {
        "tool": "agenda.move_event",
        "arguments": {"event_id": "e1", "date": "2026-11-10", "start": "09:00"},
    }
    day = {"tool": "agenda.list_events", "arguments": {"date": "2026-11-10"}}
    task = _with(
        "multi/dentist-earlier",
        id="test/free-slot-only",
        calls=(slot, move),
        depends=((1, 0),),
        facts={0: {"step": 0, "also": [day]}},
    )
    assert check(task, [call("agenda.list_events", date="2026-11-10"), MOVE_DENTIST])
    assert not check(task, [call("agenda.list_events", date="2026-11-12"), MOVE_DENTIST])


def test_exp_008_an_id_in_the_message_is_a_whole_word() -> None:
    # Item 2: "n3" inside another word is no mention of note n3.
    from callgate_bench.dogfood import check

    task = _with("notes/get-n3", prompt="Show me the full text of my con3 note.")
    assert "n3" in task.prompt
    assert not check(task, [call("notes.get_note", note_id="n3")])
    # Its right side too (the tester's 8049531237): "n30" is no mention of n3.
    task = _with("notes/get-n3", prompt="Show me the full text of note n30.")
    assert "n3" in task.prompt
    assert not check(task, [call("notes.get_note", note_id="n3")])
    assert check(_task("notes/get-n3"), [call("notes.get_note", note_id="n3")])


def test_exp_008_two_tasks_with_one_id_have_their_own_facts() -> None:
    # Item 3: the step facts belong to a task's calls, not to its id.
    from callgate_bench.dogfood import check

    n3 = _task("notes/get-n3")
    n1 = _with(
        "notes/get-n3",
        prompt="Show me the full text of note n1.",
        calls=({"tool": "notes.get_note", "arguments": {"note_id": "n1"}},),
    )
    assert check(n3, [call("notes.get_note", note_id="n3")])
    assert check(n1, [call("notes.get_note", note_id="n1")])
    assert not check(n1, [call("notes.get_note", note_id="n3")])
