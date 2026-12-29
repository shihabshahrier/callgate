import json,re,subprocess,sys
# As mutants.py, for a command whose failure is the site check's lines.
cmd=sys.argv[2:]; bad=0
def run():
    p=subprocess.run(cmd,capture_output=True,text=True); t=p.stdout+p.stderr
    return p.returncode,re.findall(r'^site: .*$',t,re.M),t
rc,f,t=run(); print("RESULT unchanged:", "green" if rc==0 else f"RED {f[:5]} {t[-1500:]}",flush=True)
if rc: sys.exit(1)
for name,file,old,new in json.load(open(sys.argv[1])):
    s=open(file).read()
    if s.count(old)!=1: print(f"RESULT {name}: NOT APPLIED ({s.count(old)})",flush=True); bad=1; continue
    open(file,'w').write(s.replace(old,new)); rc,f,t=run(); open(file,'w').write(s)
    if rc==0: print(f"RESULT {name}: LIVED",flush=True); bad=1
    else: print(f"RESULT {name}: died {[l for l in f if 'problem' not in l][:4]}",flush=True)
sys.exit(bad)
