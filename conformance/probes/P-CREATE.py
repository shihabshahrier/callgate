call("util.mark", {"value": N + "-pre"})
try:
    call("notes.create_note", {"title": N + "-x", "body": "x"})
    print("CALL-RETURNED")
except Exception as e:
    print("CALL-REFUSED", type(e).__name__)
