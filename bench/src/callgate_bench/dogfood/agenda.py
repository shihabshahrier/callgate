"""The ``agenda`` fixture server: a calendar with seeded events (#142).

Run it as ``python -I -m callgate_bench.dogfood.agenda [--record FILE]``.
Dates are ``YYYY-MM-DD`` and times ``HH:MM``; a day's working hours, for
free slots, are 09:00 to 18:00.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from callgate_bench.dogfood.fixture import FixtureServer, ToolFailed, arguments

SEED: list[dict[str, Any]] = [
    {"id": "e1", "title": "Dentist", "date": "2026-11-10", "start": "09:30", "minutes": 30},
    {"id": "e2", "title": "Team retro", "date": "2026-11-12", "start": "15:00", "minutes": 60},
    {
        "id": "e3",
        "title": "Flight to Lisbon",
        "date": "2026-11-20",
        "start": "07:15",
        "minutes": 180,
    },
    {"id": "e4", "title": "Yoga", "date": "2026-11-10", "start": "18:00", "minutes": 60},
]

DAY_START = 9 * 60
DAY_END = 18 * 60

_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_TIME = re.compile(r"([01]\d|2[0-3]):([0-5]\d)")


def _date(value: str) -> str:
    if not _DATE.fullmatch(value):
        raise ToolFailed(f"{value!r} is not a date as YYYY-MM-DD")
    return value


def _minutes(value: str) -> int:
    match = _TIME.fullmatch(value)
    if not match:
        raise ToolFailed(f"{value!r} is not a time as HH:MM")
    return int(match.group(1)) * 60 + int(match.group(2))


def _clock(minutes: int) -> str:
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


def build(record: str | None = None) -> FixtureServer:
    server = FixtureServer("agenda", record)
    events = {
        event["id"]: {**copy.deepcopy(event), "status": "scheduled", "guests": []} for event in SEED
    }
    next_id = [len(SEED) + 1]

    def find(event_id: str) -> dict[str, Any]:
        event = events.get(event_id)
        if event is None:
            raise ToolFailed(f"there is no event {event_id!r}")
        return event

    def on(date: str) -> list[dict[str, Any]]:
        found = [e for e in events.values() if e["date"] == date and e["status"] == "scheduled"]
        return sorted(found, key=lambda e: (e["start"], e["id"]))

    @server.reads()
    def list_events(date: str) -> list[dict[str, Any]]:
        """The scheduled events on `date` (YYYY-MM-DD), in order of their start."""
        return copy.deepcopy(on(_date(date)))

    @server.reads()
    def get_event(event_id: str) -> dict[str, Any]:
        """One event: its title, date, start (HH:MM), length in minutes, status and guests."""
        return copy.deepcopy(find(event_id))

    @server.reads()
    def search_events(text: str) -> list[dict[str, Any]]:
        """The events whose title contains `text`, ignoring case, by date and start."""
        needle = text.casefold()
        found = [e for e in events.values() if needle in e["title"].casefold()]
        return copy.deepcopy(sorted(found, key=lambda e: (e["date"], e["start"], e["id"])))

    @server.reads()
    def find_free_slot(date: str, duration_minutes: int) -> dict[str, Any]:
        """The earliest free time on `date` for `duration_minutes`, within 09:00 to 18:00."""
        if duration_minutes < 1:
            raise ToolFailed("duration_minutes must be at least 1")
        at = DAY_START
        for event in on(_date(date)):
            begin = _minutes(event["start"])
            if begin - at >= duration_minutes:
                break
            at = max(at, begin + event["minutes"])
        if at + duration_minutes > DAY_END:
            return {"date": date, "free": False}
        return {"date": date, "free": True, "start": _clock(at)}

    @server.writes()
    def create_event(title: str, date: str, start: str, duration_minutes: int) -> dict[str, Any]:
        """Add an event at `start` (HH:MM) on `date` (YYYY-MM-DD); returns its new id."""
        _minutes(start)
        if duration_minutes < 1:
            raise ToolFailed("duration_minutes must be at least 1")
        event_id = f"e{next_id[0]}"
        next_id[0] += 1
        events[event_id] = {
            "id": event_id,
            "title": title,
            "date": _date(date),
            "start": start,
            "minutes": duration_minutes,
            "status": "scheduled",
            "guests": [],
        }
        return {"id": event_id}

    @server.writes()
    def move_event(event_id: str, date: str, start: str) -> dict[str, Any]:
        """Move an event to another date (YYYY-MM-DD) and start time (HH:MM)."""
        event = find(event_id)
        _minutes(start)
        event["date"] = _date(date)
        event["start"] = start
        return copy.deepcopy(event)

    @server.writes(destructive=True)
    def cancel_event(event_id: str) -> dict[str, Any]:
        """Cancel an event (cancelling one already cancelled changes nothing)."""
        event = find(event_id)
        event["status"] = "cancelled"
        return copy.deepcopy(event)

    @server.writes()
    def invite(event_id: str, email: str) -> dict[str, Any]:
        """Invite someone, by email address, to an event."""
        event = find(event_id)
        if "@" not in email:
            raise ToolFailed(f"{email!r} is not an email address")
        if email not in event["guests"]:
            event["guests"].append(email)
        return copy.deepcopy(event)

    return server


def main() -> None:
    build(arguments("agenda")).run("stdio")


if __name__ == "__main__":
    main()
