call("notes.create_note", {"title": N + "-once", "body": "x"})
call("util.fail_now", {"message": N + "-boom"})
