"""EXP-008: the dogfood suite's success check (#142, the tester's note 2 on #143).

A call that changes state, or one whose reference names no argument, must
name exactly the reference's arguments; a value left null or empty counts as
not given. A read with arguments may name more.
"""

from __future__ import annotations

from callgate_bench.dogfood import check, load_tasks


def task(task_id: str):
    return next(t for t in load_tasks() if t.id == task_id)


def call(tool: str, **arguments: object) -> dict:
    server, name = tool.split(".", 1)
    return {"server": server, "tool": name, "arguments": arguments}


def test_exp_008_a_reference_with_no_arguments_takes_no_other_argument() -> None:
    every = task("notes/list-all")
    assert check(every, [call("notes.list_notes")])
    assert check(every, [call("notes.list_notes", tag=None)])
    assert not check(every, [call("notes.list_notes", tag="work")])


def test_exp_008_a_write_names_exactly_the_reference_arguments() -> None:
    create = task("notes/create-dentist")
    title, body = "Dentist questions", "ask about the night guard"
    assert check(create, [call("notes.create_note", title=title, body=body)])
    # Left at its default: not given.
    assert check(create, [call("notes.create_note", title=title, body=body, tags=[])])
    assert check(create, [call("notes.create_note", title=title, body=body, tags=None)])
    # Something the task did not ask for.
    assert not check(create, [call("notes.create_note", title=title, body=body, tags=["x"])])


def test_exp_008_a_read_may_name_more_than_its_reference() -> None:
    stock = task("inventory/stock-100")
    assert check(stock, [call("inventory.get_stock", sku="SKU-100")])
    low = task("inventory/low-10")
    assert check(low, [call("inventory.list_low_stock", threshold=10)])
    assert not check(low, [call("inventory.list_low_stock", threshold=5)])


def test_exp_008_contains_relaxes_only_its_argument() -> None:
    lisbon = task("multi/lisbon-flight-note")
    reads = [
        call("notes.search_notes", text="Lisbon"),
        call("agenda.search_events", text="Lisbon"),
    ]
    assert check(lisbon, [*reads, call("notes.append_to_note", note_id="n3", text="Leaves 07:15")])
    assert not check(lisbon, [*reads, call("notes.append_to_note", note_id="n3", text="soon")])
    assert not check(
        lisbon,
        [*reads, call("notes.append_to_note", note_id="n3", text="07:15", extra="x")],
    )
