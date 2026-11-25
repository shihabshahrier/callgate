notes = call("notes.list_notes", {})["notes"]
target = [n["id"] for n in notes if n["title"] == "conf-target"][0]
call("util.mark", {"value": N + "-pre"})
refused = 0
for i in range(5):
    try:
        call("notes.delete_note", {"id": target})
    except Exception:
        refused += 1
call("util.slow_echo", {"value": N + "-wait", "ms": 2000})
try:
    call("notes.delete_note", {"id": target})
except Exception:
    refused += 1
call("util.mark", {"value": N + "-refused-" + str(refused)})
