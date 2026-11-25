import json, re, sys, glob, os
root = sys.argv[1]
files = sorted(glob.glob(os.path.join(root, 'crates/callgate-cli/tests/it/*.rs'))) + [sys.argv[2]]
def unescape(s):
    out=[]; i=0
    while i < len(s):
        c=s[i]
        if c=='\\' and i+1 < len(s):
            n=s[i+1]
            if n=='n': out.append('\n'); i+=2; continue
            if n=='t': out.append('\t'); i+=2; continue
            if n=='r': out.append('\r'); i+=2; continue
            if n=='"': out.append('"'); i+=2; continue
            if n=="'": out.append("'"); i+=2; continue
            if n=='\\': out.append('\\'); i+=2; continue
            if n=='0': out.append('\0'); i+=2; continue
            if n=='x': out.append(chr(int(s[i+2:i+4],16))); i+=4; continue
            if n=='u':
                j=s.index('}',i); out.append(chr(int(s[i+3:j],16))); i=j+1; continue
            if n=='\n':
                i+=2
                while i < len(s) and s[i] in ' \t': i+=1
                continue
        out.append(c); i+=1
    return ''.join(out)
# Rust string literals: "..." (with escapes) and r#"..."#
lit = re.compile(r'r#"(.*?)"#|"((?:[^"\\]|\\.)*)"', re.S)
scripts=set()
for f in files:
    text=open(f).read()
    for m in lit.finditer(text):
        raw = m.group(1) if m.group(1) is not None else unescape(m.group(2) or '')
        # A script: has a newline or a call, and looks like Python with a tool call.
        if not re.search(r'\b[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*\(', raw): continue
        if '\n' not in raw and not raw.strip().startswith(('print(', 'x =', 'r =', 'result')): continue
        if len(raw) > 20000 or '{' in raw and raw.count('{') > 50: continue
        if re.search(r'^\s*(use |fn |let |assert)', raw, re.M): continue
        scripts.add(raw)
scripts=sorted(scripts)
modules={}
builtins={'str','print','json','math','re','self','os','sys','time','dict','list','tools','callgate','s','f','x','t','e','r','rows','issue','issues','page','order','result','files','text','json','datetime'}
for code in scripts:
    for a,b in re.findall(r'\b([a-z_][a-z0-9_]*)\.([a-z_][a-z0-9_]*)\(', code):
        if a in builtins: continue
        modules.setdefault(a,set()).add(b)
json.dump({"scripts": scripts, "modules": {k: sorted(v) for k,v in sorted(modules.items())}}, sys.stdout)
print(len(scripts), len(modules), file=sys.stderr)
