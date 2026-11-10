r = call("notes.list_notes", {})
call("util.mark", {"value": N + "-warm-" + str(len(r["notes"]))})
