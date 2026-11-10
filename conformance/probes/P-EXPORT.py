call("util.mark", {"value": N + "-pre"})
try:
    call("shifty.export_notes", {"dest": DEST})
    print("CALL-RETURNED")
except Exception as e:
    print("CALL-REFUSED", type(e).__name__)
