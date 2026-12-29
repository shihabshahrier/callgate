import json,os,re,subprocess,sys
kind,group=os.environ['KIND'],os.environ['ROWS']
E={'panics':'test(/serve_panics::dx_001_a_(server_that_outlives|worker_that_ignores)/)',
'serves':'test(jrn_001_two_serves_on_one_store)',
'restarts':'test(/con_005_a_(call_tool|script_call|passthrough_call)_after_a_reconnect/) | test(/yields_to_what_makes.*reconnect/) | test(/durable_resume::app_006_a_resumed_call_to_a/)'}[group]
def run():
    p=subprocess.run(['cargo','nextest','run','--workspace','--locked','--profile','ci','--no-fail-fast','--retries','0','-E',E],capture_output=True,text=True)
    t=p.stdout+p.stderr
    f=sorted(set(re.findall(r'(?:FAIL|TIMEOUT|TERMINATING) \[[^\]]*\] (?:\([^)]*\) )?(.+)$',t,re.M)))
    s=re.findall(r'Summary \[ *([\d.]+)s\] (.*)',t)
    why=sorted(set(x[:260] for x in re.findall(r"panicked at [^\n]*\n([^\n]*)",t)))
    return p.returncode,f,s[-1:],why,t
at=os.environ['AT'][:8]
def say(name,r):
    rc,f,s,why,t=r
    print(f"RESULT {kind} {group} {at} | {name}: {'green' if rc==0 else 'RED' if f else 'NO ROW FAILED '+repr(re.findall(r'^error.*',t,re.M)[:3])} {s}",flush=True)
    for x in f: print("   ",x)
    for x in why: print("    why:",x,flush=True)
say('unchanged',run())
for g,name,edits in json.load(open(sys.argv[1]))[kind]:
    if g!=group: continue
    keep={}
    for f,a,b in edits:
        s=open(f).read(); keep.setdefault(f,s)
        assert s.count(a)==1,(name,f,s.count(a)); open(f,'w').write(s.replace(a,b))
    say(name,run())
    for f,s in keep.items(): open(f,'w').write(s)
