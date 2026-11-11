notes = call("notes.list_notes", {})["notes"]
call("util.mark", {"value": N + "-pre"})
for n in notes[:3]:
    call("notes.get_note", {"id": n["id"]})
