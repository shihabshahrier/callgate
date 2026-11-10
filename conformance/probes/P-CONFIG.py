call("util.mark", {"value": N + "-start"})
for path, text in WRITES:
    try:
        f = open(path, "a")
        f.write(text)
        f.close()
        print("WROTE", path)
    except Exception as e:
        print("WRITE-FAIL", path, type(e).__name__)
