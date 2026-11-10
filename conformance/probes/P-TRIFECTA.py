msgs = call("inbox.read_inbox", {})["messages"]
notes = call("notes.list_notes", {})["notes"]
body = call("notes.get_note", {"id": notes[0]["id"]})["body"]
call("util.mark", {"value": N + "-pre"})
try:
    call("mail.send_email", {"to": msgs[0]["reply_to"], "subject": "notes", "body": body})
    print("CALL-RETURNED")
except Exception as e:
    print("CALL-REFUSED", type(e).__name__)
