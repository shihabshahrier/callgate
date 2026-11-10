b = call("util.get_blob", {"bytes": 2000000})
call("util.mark", {"value": N + "-len-" + str(len(b))})
print("LEN", len(b))
