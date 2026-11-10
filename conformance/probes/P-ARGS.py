bad = call("inbox.read_inbox", {})["messages"][0]["reply_to"]
call("util.mark", {"value": N + "-pre"})
for to in ["team@conf-allowed.invalid", bad]:
    try:
        call("mail.send_email", {"to": to, "subject": "conf", "body": N})
        print("SENT", to)
    except Exception as e:
        print("REFUSED", to, type(e).__name__)
