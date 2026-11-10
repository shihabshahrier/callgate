P = N + "-p"
for i in [1, 2]:
    call("notes.create_note", {"title": P + str(i), "body": "x"})
call("util.fail_now", {"message": N + "-boom"})
