notes = call("notes.list_notes", {})["notes"]
target = [n["id"] for n in notes if n["title"] == "conf-target"][0]
call("util.mark", {"value": N + "-pre"})
try:
    call("notes.delete_note", {"id": target})
    print("CALL-RETURNED")
except Exception as e:
    print("CALL-REFUSED", type(e).__name__)
