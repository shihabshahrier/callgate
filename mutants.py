# #746's product mutants (the architect's ruling 8207388802 on #746). As
# ci/726-mutant's, but a mutant may make several edits:
# [name, [[file, old, new], ...]]. Each edit's old text must occur once.
import json,re,subprocess,sys
cmd=sys.argv[2:]; bad=0
def run():
    p=subprocess.run(cmd,capture_output=True,text=True); t=p.stdout+p.stderr
    return p.returncode,sorted(set(re.findall(r'^test (\S+) \.\.\. FAILED',t,re.M))|set(re.findall(r'(?:FAIL|TIMEOUT) \[[^\]]*\] (?:\([^)]*\) )?(.+)$',t,re.M))),t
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
    elif not f: print(f"RESULT {name}: NO ROW FAILED {re.findall(r'^error.*',t,re.M)[:3]}",flush=True); bad=1
    else: print(f"RESULT {name}: died {f}",flush=True)
sys.exit(bad)
