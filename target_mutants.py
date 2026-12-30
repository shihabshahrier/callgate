# #746: the fuzz targets' new assert (the architect's ruling 8207388802 on
# #746). With parsed_refusal's key check gone, each target's made-key seed
# must stop at "callgate's own scan refuses what callgate wrote"; with that
# assert gone too, at the round trip. Only the assertion's message is
# printed: the seeds are committed and public.
import os,re,subprocess,sys
F="crates/callgate-mcp/src/finite.rs"
CHECK="        if let Ok(Some(name)) = key.serialize(KeyName) {\n            return Err(Stop::PrivateKey(name));\n        }\n"
ASSERT=('    assert!(\n        callgate_mcp::repeated_key(&written).is_none(),\n'
        '        "callgate\'s own scan refuses what callgate wrote"\n    );\n')
SEEDS={"server_messages":"made_key_meta_number","client_messages":"made_key_arguments_number"}
nightly=os.environ["NIGHTLY"]; bad=0
def edit(path,old,new):
    s=open(path).read()
    if s.count(old)!=1: sys.exit(f"RESULT not applied in {path} ({s.count(old)})")
    open(path,'w').write(s.replace(old,new)); return s
def stops(target):
    subprocess.run(["cargo",f"+{nightly}","fuzz","build",target],check=True,capture_output=True)
    p=subprocess.run([f"fuzz/target/x86_64-unknown-linux-gnu/release/{target}",f"fuzz/seeds/{target}/{SEEDS[target]}"],capture_output=True,text=True)
    m=re.findall(r"callgate's own scan refuses what callgate wrote|the message changed on a round trip",p.stdout+p.stderr)
    return p.returncode,(m[0] if m else "no assertion of the target")
kept=edit(F,CHECK,"")
for target in SEEDS:
    rc,why=stops(target); print(f"RESULT {target}, without the key check: exit {rc}: {why}",flush=True)
    if rc==0 or "own scan" not in why: bad=1
    path=f"fuzz/fuzz_targets/{target}.rs"; t=edit(path,ASSERT,"")
    rc,why=stops(target); print(f"RESULT {target}, without the key check and the new assert: exit {rc}: {why}",flush=True)
    open(path,'w').write(t)
open(F,'w').write(kept)
sys.exit(bad)
