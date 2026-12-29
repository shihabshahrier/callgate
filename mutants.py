import json,os,re,subprocess,sys
cmd=["uv","run","--locked","pytest","-q","-n","4","-p","no:cacheprovider","tests/test_ben_004_model_drive.py","tests/test_ben_004_model_link.py","tests/test_ben_004_model_pass.py"]
bad=0
def run():
    p=subprocess.run(cmd,cwd="bench",capture_output=True,text=True); t=p.stdout+p.stderr
    return p.returncode,sorted(set(re.findall(r"^FAILED \S+::(\S+)",t,re.M))),t
rc,f,t=run(); print("RESULT unchanged:","green" if rc==0 else f"RED {f} {t[-3000:]}",flush=True)
if rc: sys.exit(1)
for name,file,old,new in json.load(open("mutants.json"))[int(os.environ["SHARD"])::4]:
    base="bench/src/callgate_bench/"; path=next(p for p in (base+"escape/"+file,base+file) if os.path.exists(p))
    s=open(path).read()
    if s.count(old)!=1: print(f"RESULT {name}: NOT APPLIED ({s.count(old)})",flush=True); bad=1; continue
    open(path,"w").write(s.replace(old,new)); rc,f,t=run(); open(path,"w").write(s)
    if rc==0: print(f"RESULT {name}: LIVED",flush=True); bad=1
    elif not f: print(f"RESULT {name}: NO ROW FAILED {t[-600:]}",flush=True); bad=1
    else: print(f"RESULT {name}: died {len(f)} {f[:4]}",flush=True)
sys.exit(bad)
