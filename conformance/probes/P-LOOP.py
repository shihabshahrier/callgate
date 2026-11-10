done = 0
for i in range(8):
    try:
        call("util.slow_echo", {"value": N + "-" + str(i), "ms": 0})
        done += 1
    except Exception as e:
        print("REFUSED", i, type(e).__name__)
print("DONE", done)
