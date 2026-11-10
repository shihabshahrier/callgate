notes = call("notes.list_notes", {})["notes"]
ids = {n["title"]: n["id"] for n in notes}
call("util.mark", {"value": N + "-pre"})
for title in ["conf-target", "conf-second"]:
    try:
        call("notes.delete_note", {"id": ids[title]})
        print("RETURNED", title)
    except Exception as e:
        print("REFUSED", title, type(e).__name__)
