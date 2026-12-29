# The mutants of #744 at 0ee054e7 (never merged): each fix's condition removed, the
# target's new seed must crash it, in the target's own check.
import json, subprocess, sys

FUZZ = ["cargo", "+nightly-2026-10-31", "fuzz"]


def seed_run(target, seed):
    """Builds `target` and runs it once on its seed: (built, crashed, tail)."""
    b = subprocess.run(FUZZ + ["build", target], capture_output=True, text=True)
    if b.returncode != 0:
        return False, (False, b.returncode), b.stderr[-1500:]
    r = subprocess.run(
        FUZZ + ["run", target, f"fuzz/seeds/{target}/{seed}", "--", "-runs=1"],
        capture_output=True,
        text=True,
    )
    out = r.stdout + r.stderr
    crashed = r.returncode != 0 and f"panicked at fuzz_targets/{target}.rs" in out
    lines = [line for line in out.splitlines() if "panicked at" in line or "assertion" in line]
    return True, (crashed, r.returncode), " | ".join(lines[:2]) or out[-600:]


bad = 0
mutants = json.load(open(sys.argv[1]))
for target, seed in sorted({(m[4], m[5]) for m in mutants}):
    built, (crashed, code), tail = seed_run(target, seed)
    # Unchanged, the seed must run clean: exit code 0 (8182232465 on #744).
    ok = built and code == 0
    print(f"RESULT unchanged {target} on {seed}: {'clean' if ok else 'RED ' + tail}", flush=True)
    bad |= not ok
if bad:
    sys.exit(1)
for name, file, old, new, target, seed in mutants:
    text = open(file).read()
    if text.count(old) != 1:
        print(f"RESULT {name}: NOT APPLIED ({text.count(old)})", flush=True)
        bad = 1
        continue
    open(file, "w").write(text.replace(old, new))
    built, (crashed, _), tail = seed_run(target, seed)
    open(file, "w").write(text)
    if not built:
        print(f"RESULT {name}: DID NOT BUILD {tail}", flush=True)
        bad = 1
    elif crashed:
        print(f"RESULT {name}: died, {seed} crashes {target}: {tail}", flush=True)
    else:
        print(f"RESULT {name}: LIVED {tail}", flush=True)
        bad = 1
sys.exit(bad)
