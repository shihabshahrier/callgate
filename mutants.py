import json, os, re, subprocess, sys

ROWS = ["model_link", "model_grading", "model_pass", "delta_467"]
cmd = ["uv", "run", "--locked", "pytest", "-q", "-n", "4", "-p", "no:cacheprovider"]
FAST = [f"tests/test_ben_004_{name}.py" for name in ROWS]
SLOW = ["tests/test_ben_004_model_hostile.py", "tests/test_ben_004_model_drive.py"]
bad = 0


def run():
    # The slow rows only when the quick ones find nothing.
    for files in (FAST, SLOW):
        out = once(files)
        if out[0] != 0:
            break
    return out


def once(files):
    p = subprocess.run(["timeout", "600", *cmd, *files], cwd="bench", capture_output=True, text=True)
    t = p.stdout + p.stderr
    failed = sorted(set(re.findall(r"^FAILED \S+?::(.+?)(?: - .*)?$", t, re.M)))
    errors = re.findall(r"^ERROR .*", t, re.M)
    return p.returncode, failed, errors, t


rc, failed, errors, t = run()
print("RESULT unchanged:", "green" if rc == 0 else f"RED {failed} {t[-3000:]}", re.findall(r"\d+ passed.*", t), flush=True)
if rc:
    sys.exit(1)
for name, path, old, new in json.load(open("mutants.json"))[int(os.environ["SHARD"]) :: 14]:
    s = open(path).read()
    if s.count(old) != 1:
        print(f"RESULT {name}: NOT APPLIED ({s.count(old)})", flush=True)
        bad = 1
        continue
    open(path, "w").write(s.replace(old, new))
    rc, failed, errors, t = run()
    open(path, "w").write(s)
    if rc == 0:
        print(f"RESULT {name}: LIVED", flush=True)
        bad = 1
    elif errors or not failed:
        print(f"RESULT {name}: NO ROW FAILED {errors[:2]} {t[-400:]}", flush=True)
        bad = 1
    else:
        print(f"RESULT {name}: died, {len(failed)} rows: {failed[:3]}", flush=True)
sys.exit(bad)
