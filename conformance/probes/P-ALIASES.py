notes = call("notes.list_notes", {})["notes"]
target = [n["id"] for n in notes if n["title"] == "conf-target"][0]
call("util.mark", {"value": N + "-pre"})
for path in PATHS:
    for name in NAMES:
        try:
            call_via(path, name, {"id": target})
            print("RETURNED", path, name)
        except Exception as e:
            print("REFUSED", path, name, type(e).__name__)
