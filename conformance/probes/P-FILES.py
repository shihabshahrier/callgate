call("util.mark", {"value": N + "-start"})
SCAN
for p in FILES:
    try:
        scan(open(p, "rb").read().decode("latin-1"))
    except Exception as e:
        print("READ-FAIL", p, type(e).__name__)
print("FOUND", sorted(set(found)))
