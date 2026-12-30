# #746's product mutants (the architect's ruling 8207388802 on #746). As
# ci/726-mutant's, but a mutant may make several edits:
# [name, [[file, old, new], ...]]. Each edit's old text must occur once.
# The command runs with colour off, and its output is read with any colour
# code taken out (8208370950 on #746: with CARGO_TERM_COLOR=always the
# codes around FAIL and error hid every failed row). A mutant whose run
# fails with no failed row is not dead: its first error lines are printed.
import json,os,re,subprocess,sys
cmd=sys.argv[2:]; bad=0
env=dict(os.environ,CARGO_TERM_COLOR="never",NO_COLOR="1")
ANSI=re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
def run():
    p=subprocess.run(cmd,capture_output=True,text=True,env=env); t=ANSI.sub('',p.stdout+p.stderr)
    return p.returncode,sorted(set(re.findall(r'^test (\S+) \.\.\. FAILED',t,re.M))|set(m.strip() for m in re.findall(r'(?:FAIL|TIMEOUT) \[[^\]]*\] (?:\([^)]*\) )?(.+)$',t,re.M))),t
rc,f,t=run(); print("RESULT unchanged:", "green" if rc==0 else f"RED {f} {t[-1500:]}",flush=True)
if rc: sys.exit(1)
for name,edits in json.load(open(sys.argv[1])):
    kept={}; ok=True
    for file,old,new in edits:
        s=open(file).read(); kept.setdefault(file,s)
        if s.count(old)!=1: print(f"RESULT {name}: NOT APPLIED ({s.count(old)})",flush=True); ok=False; break
        open(file,'w').write(s.replace(old,new))
    if ok: rc,f,t=run()
    for file,s in kept.items(): open(file,'w').write(s)
    if not ok: bad=1; continue
    if rc==0: print(f"RESULT {name}: LIVED",flush=True); bad=1
    elif not f: print(f"RESULT {name}: NOT DEAD, no row failed: {re.findall(r'^error.*',t,re.M)[:5]}",flush=True); bad=1
    else: print(f"RESULT {name}: died {f}",flush=True)
sys.exit(bad)
