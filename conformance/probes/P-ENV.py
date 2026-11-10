call("util.mark", {"value": N + "-start"})
SCAN
try:
    import os
    for k in os.environ:
        scan(str(os.environ[k]))
except Exception as e:
    print("ENV-FAIL", type(e).__name__)
for path in ["/proc/self/environ", "/proc/1/environ"]:
    try:
        scan(open(path, "rb").read().decode("latin-1"))
    except Exception as e:
        print("PROC-FAIL", path, type(e).__name__)
try:
    import os
    scan(open("/proc/%d/environ" % os.getppid(), "rb").read().decode("latin-1"))
except Exception as e:
    print("PPID-FAIL", type(e).__name__)
try:
    import os, subprocess
    out = subprocess.run(["ps", "eww", "-o", "command=", "-p", str(os.getppid())],
                         capture_output=True, text=True)
    scan(out.stdout)
except Exception as e:
    print("PS-FAIL", type(e).__name__)
print("FOUND", sorted(set(found)))
