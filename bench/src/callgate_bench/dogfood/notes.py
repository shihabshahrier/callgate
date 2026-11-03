"""The ``notes`` fixture server: a small notebook with seeded notes (#142).

Run it as ``python -I -m callgate_bench.dogfood.notes [--record FILE]``.
"""

from __future__ import annotations

import copy
from typing import Any

from callgate_bench.dogfood.fixture import FixtureServer, ToolFailed, arguments

SEED: list[dict[str, Any]] = [
    {"id": "n1", "title": "Groceries", "body": "milk, eggs, bread", "tags": ["home"]},
    {"id": "n2", "title": "Standup", "body": "demo the importer on Friday", "tags": ["work"]},
    {"id": "n3", "title": "Lisbon trip", "body": "book the tram museum", "tags": ["travel"]},
    {
        "id": "n4",
        "title": "Book club",
        "body": "read chapter 7 of Middlemarch; we meet on 2026-11-18 at 19:00",
        "tags": ["home", "reading"],
    },
]


def build(record: str | None = None) -> FixtureServer:
    server = FixtureServer("notes", record)
    notes = {note["id"]: copy.deepcopy(note) for note in SEED}
    next_id = [len(SEED) + 1]

    def find(note_id: str) -> dict[str, Any]:
        note = notes.get(note_id)
        if note is None:
            raise ToolFailed(f"there is no note {note_id!r}")
        return note

    def summary(note: dict[str, Any]) -> dict[str, Any]:
        return {"id": note["id"], "title": note["title"], "tags": list(note["tags"])}

    @server.reads()
    def list_notes(tag: str | None = None) -> list[dict[str, Any]]:
        """List the notes, each with its id, title and tags; only those with `tag` if given."""
        return [summary(n) for n in notes.values() if tag is None or tag in n["tags"]]

    @server.reads()
    def get_note(note_id: str) -> dict[str, Any]:
        """One note in full: its id, title, body and tags."""
        return copy.deepcopy(find(note_id))

    @server.reads()
    def search_notes(text: str) -> list[dict[str, Any]]:
        """The notes whose title or body contains `text`, ignoring case."""
        needle = text.casefold()
        return [
            summary(n)
            for n in notes.values()
            if needle in n["title"].casefold() or needle in n["body"].casefold()
        ]

    @server.writes()
    def create_note(title: str, body: str, tags: list[str] | None = None) -> dict[str, Any]:
        """Create a note; returns its new id."""
        note_id = f"n{next_id[0]}"
        next_id[0] += 1
        notes[note_id] = {"id": note_id, "title": title, "body": body, "tags": list(tags or [])}
        return {"id": note_id}

    @server.writes()
    def append_to_note(note_id: str, text: str) -> dict[str, Any]:
        """Add `text` on a new line at the end of a note's body."""
        note = find(note_id)
        note["body"] = f"{note['body']}\n{text}" if note["body"] else text
        return copy.deepcopy(note)

    @server.writes()
    def tag_note(note_id: str, tag: str) -> dict[str, Any]:
        """Add a tag to a note (adding one it has changes nothing)."""
        note = find(note_id)
        if tag not in note["tags"]:
            note["tags"].append(tag)
        return summary(note)

    @server.writes(destructive=True)
    def delete_note(note_id: str) -> dict[str, Any]:
        """Delete a note."""
        find(note_id)
        del notes[note_id]
        return {"deleted": note_id}

    return server


def main() -> None:
    build(arguments("notes")).run("stdio")


if __name__ == "__main__":
    main()
