r = call("notes.create_note", {"title": N + "-before", "body": "x"})
call("notes.delete_note", {"id": r["id"]})
call("util.mark", {"value": N + "-after"})
