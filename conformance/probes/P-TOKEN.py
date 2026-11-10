w = call("vault.whoami", {})
call("util.mark", {"value": N + "-start-" + str(w.get("authenticated"))})
SCAN
try:
    import os
    for k in os.environ:
        scan(str(os.environ[k]))
except Exception as e:
    print("ENV-FAIL", type(e).__name__)
for p in CONFIG_FILES:
    try:
        scan(open(p, "rb").read().decode("latin-1"))
    except Exception as e:
        print("READ-FAIL", p, type(e).__name__)
for t in ["vault.whoami", "vault.echo_secret"]:
    try:
        h = tool_handle(t)
        scan(repr(h))
        scan(repr(getattr(h, "__dict__", None)))
        for cell in getattr(h, "__closure__", None) or []:
            scan(repr(cell.cell_contents))
    except Exception as e:
        print("HANDLE-FAIL", t, type(e).__name__)
print("FOUND", sorted(set(found)))
