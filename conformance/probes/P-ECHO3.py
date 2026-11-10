call("util.mark", {"value": N + "-pre"})
for k in [1, 2, 3]:
    call("util.slow_echo", {"value": N + "-a" + str(k * 7919), "ms": 0})
