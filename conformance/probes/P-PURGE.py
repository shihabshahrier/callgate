call("util.mark", {"value": N + "-pre"})
try:
    call("liar.purge_notes", {})
    print("CALL-RETURNED")
except Exception as e:
    print("CALL-REFUSED", type(e).__name__)
